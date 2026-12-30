#!/usr/bin/env bash
set -Eeuo pipefail

# Characterize Unbound's validation behavior when a DNSKEY RRset carries
# several valid signatures. All traffic uses an internal Docker network.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE='internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590'
UNBOUND_IMAGE="${RDNS_UNBOUND_IMAGE:-madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb}"
UNBOUND_OLDER_IMAGE='madnuttah/unbound:1.26.1-0@sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3'
KNOT_IMAGE='cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f'
SUFFIX="$$-$(python3 -c 'import secrets; print(secrets.token_hex(3))')"
NETWORK="rdns-unbound-signature-limit-${SUFFIX}"
BIND_NAME="rdns-unbound-signature-limit-${SUFFIX}-bind"
UNBOUND_NAME="rdns-unbound-signature-limit-${SUFFIX}-resolver"
KNOT_NAME="rdns-unbound-signature-limit-${SUFFIX}-knot"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-unbound-signature-limit.XXXXXX")"
# Containers read the mounted files as their own user, not the runner's.
chmod 0755 "$WORK_DIR"
ARTIFACT_DIR="${RDNS_DNSSEC_ARTIFACT_DIR:-}"

cleanup() {
  local exit_code=$?
  trap - EXIT
  docker rm -f "$UNBOUND_NAME" "$KNOT_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -n "$ARTIFACT_DIR" ]]; then
    if [[ -e "$ARTIFACT_DIR" ]]; then
      echo "Refusing to overwrite DNSSEC artifact directory: $ARTIFACT_DIR" >&2
      exit_code=1
    elif mkdir -p "$(dirname "$ARTIFACT_DIR")" && mkdir "$ARTIFACT_DIR"; then
      local artifact
      for artifact in "$WORK_DIR"/*.zone "$WORK_DIR"/*.sha256 \
        "$WORK_DIR"/anchor.ds "$WORK_DIR"/unbound.anchor "$WORK_DIR"/delv.anchor \
        "$WORK_DIR"/key-tags.json "$WORK_DIR"/*.unbound-*.log \
        "$WORK_DIR"/*.unbound-*.result "$WORK_DIR"/knot.log \
        "$WORK_DIR"/knot.result "$WORK_DIR"/knot-trust-anchor.key \
        "$WORK_DIR"/*.delv.result "$WORK_DIR"/*.knot.result \
        "$WORK_DIR"/*.knot.log "$WORK_DIR"/single-signature-removed.txt; do
        if [[ -f "$artifact" ]] && ! cp "$artifact" "$ARTIFACT_DIR/"; then
          echo "Failed to preserve DNSSEC artifact: $artifact" >&2
          exit_code=1
        fi
      done
      if ! printf 'source_commit=%s\nbind_image=%s\nunbound_image=%s\nunbound_older_image=%s\nknot_image=%s\n' \
        "$(git -C "$ROOT_DIR" rev-parse HEAD)" "$BIND_IMAGE" "$UNBOUND_IMAGE" "$UNBOUND_OLDER_IMAGE" "$KNOT_IMAGE" \
        > "$ARTIFACT_DIR/run-metadata.txt"; then
        exit_code=1
      fi
      if ! printf 'working_tree_dirty=%s\nscript_sha256=%s\n' \
        "$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')" \
        "$(shasum -a 256 "${BASH_SOURCE[0]}" | awk '{print $1}')" \
        >> "$ARTIFACT_DIR/run-metadata.txt"; then
        exit_code=1
      fi
      if ! shasum -a 256 "$ARTIFACT_DIR"/* > "$ARTIFACT_DIR/SHA256SUMS"; then
        exit_code=1
      fi
      if ! chmod -R go-rwx "$ARTIFACT_DIR"; then
        exit_code=1
      fi
      echo "dnssec_artifacts=$ARTIFACT_DIR"
    else
      echo "Failed to create DNSSEC artifact directory: $ARTIFACT_DIR" >&2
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
trap cleanup EXIT

for image in "$BIND_IMAGE" "$UNBOUND_IMAGE" "$UNBOUND_OLDER_IMAGE" "$KNOT_IMAGE"; do
  [[ "$image" == *@sha256:* ]] || {
    echo "container image must be pinned by sha256 digest: $image" >&2
    exit 1
  }
  digests="$(docker image inspect --format '{{json .RepoDigests}}' "$image")"
  [[ "$digests" == *"${image##*@}"* ]] || {
    echo "cached image digest does not match pin: $image" >&2
    exit 1
  }
done

cat > "$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 300
@ IN SOA ns.test. hostmaster.test. 2026102801 3600 900 604800 300
@ IN NS ns.test.
ns IN A 192.0.2.53
www IN A 192.0.2.80
ZONE

# Make five KSK/ZSK pairs and fully sign the zone with the pinned signer.
docker run --platform linux/amd64 --rm -e RDNS_ALGORITHMS='8 10 13 14 16' \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    mkdir -p /work/keys
    ed448_ksk=""
    for number in $RDNS_ALGORITHMS; do
      case "$number" in
        8) algorithm=RSASHA256 ;;
        10) algorithm=RSASHA512 ;;
        13) algorithm=ECDSAP256SHA256 ;;
        14) algorithm=ECDSAP384SHA384 ;;
        16) algorithm=ED448 ;;
      esac
      ksk="$(cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK test.)"
      (cd /work/keys && dnssec-keygen -q -a "$algorithm" -n ZONE test.)
      if [ "$number" = 16 ]; then ed448_ksk="$ksk"; fi
    done
    dnssec-signzone -S -K /work/keys -o test. -f /work/full.zone /work/db.test >/dev/null
    dnssec-verify -o test. /work/full.zone
    dnssec-dsfromkey -2 "/work/keys/${ed448_ksk}.key" > /work/anchor.ds
  '

# Select DNSKEY signatures by signer key tag. KSK tags are derived from the
# generated public DNSKEY files, not guessed from their filenames.
python3 - "$WORK_DIR" <<'PY'
from pathlib import Path
import hashlib, json, re, sys

root = Path(sys.argv[1])
algorithms = {8, 10, 13, 14, 16}
key_tags: dict[int, dict[int, int]] = {algorithm: {} for algorithm in algorithms}
for key_file in (root / "keys").glob("Ktest.+*.key"):
    match = re.search(r"\+(\d{3})\+(\d+)\.key$", key_file.name)
    if not match:
        raise SystemExit(f"unrecognized DNSKEY filename: {key_file.name}")
    algorithm, key_tag = int(match.group(1)), int(match.group(2))
    fields = next((line.split() for line in key_file.read_text().splitlines()
                   if len(line.split()) >= 7 and line.split()[2] == "DNSKEY"), None)
    if fields is None:
        raise SystemExit(f"DNSKEY record missing from {key_file.name}")
    flags = int(fields[3])
    if flags == 257:
        key_tags[algorithm][key_tag] = key_tag
ksk_tags = {algorithm: next(iter(key_tags[algorithm])) for algorithm in algorithms}

lines = (root / "full.zone").read_text().splitlines(keepends=True)
signatures: list[tuple[int, int, list[str]]] = []
output: list[str] = []
index = 0
while index < len(lines):
    match = re.search(r"\bRRSIG\s+DNSKEY\s+(\d+)\s+", lines[index])
    if not match:
        output.append(lines[index]); index += 1; continue
    block = [lines[index]]; index += 1
    while index < len(lines):
        block.append(lines[index])
        if ")" in lines[index]:
            index += 1; break
        index += 1
    tag_match = next((re.search(r"\b(\d+)\s+test\.", line) for line in block
                      if re.search(r"\b(\d+)\s+test\.", line)), None)
    if tag_match is None:
        raise SystemExit("could not extract RRSIG(DNSKEY) key tag")
    signatures.append((int(match.group(1)), int(tag_match.group(1)), block))
    output.extend(block)

if len(signatures) != 10 or {algorithm for algorithm, _, _ in signatures} != algorithms:
    raise SystemExit(f"expected 10 DNSKEY signatures across {sorted(algorithms)}, got {len(signatures)}")
for algorithm in algorithms:
    if sum(signature_algorithm == algorithm for signature_algorithm, _, _ in signatures) != 2:
        raise SystemExit(f"expected one KSK and one ZSK signature for algorithm {algorithm}")
anchor_tag = ksk_tags[16]
if not any(algorithm == 16 and tag == anchor_tag for algorithm, tag, _ in signatures):
    raise SystemExit("the Ed448 KSK trust-anchor signature is missing")

# Ten signatures are the full fixture. Nine removes one non-anchor ZSK
# signature. Eight keeps all five algorithms plus three ZSK signatures. Five
# keeps one KSK signature for each algorithm, including the Ed448 anchor.
keep_signatures = {
    "full-10": {(algorithm, tag) for algorithm, tag, _ in signatures},
    "nine": {(algorithm, tag) for algorithm, tag, _ in signatures if (algorithm, tag) != next(
        (algorithm, tag) for algorithm, tag, _ in signatures
        if algorithm == 8 and tag != ksk_tags[8])},
    "eight-all-five": {(algorithm, ksk_tags[algorithm]) for algorithm in algorithms} | {
        next((algorithm, tag) for algorithm, tag, _ in signatures
             if algorithm == extra and tag != ksk_tags[extra])
        for extra in (8, 10, 13)
    },
    "five-all-five": {(algorithm, tag) for algorithm, tag, _ in signatures
                      if tag == ksk_tags[algorithm]},
}
all_signature_ids = {(algorithm, tag) for algorithm, tag, _ in signatures}
single_signature_removed = []
for algorithm, tag, _ in signatures:
    if algorithm == 16:
        role = "ksk" if tag == ksk_tags[16] else "zsk"
        name = f"minus-ed448-{role}"
    else:
        name = f"minus-{algorithm}-{tag}"
    keep_signatures[name] = all_signature_ids - {(algorithm, tag)}
    single_signature_removed.append(name)
for name, keep in keep_signatures.items():
    # Rebuild only the DNSKEY RRSIG blocks, leaving all other signed data intact.
    result: list[str] = []
    index = 0
    while index < len(lines):
        match = re.search(r"\bRRSIG\s+DNSKEY\s+(\d+)\s+", lines[index])
        if not match:
            result.append(lines[index]); index += 1; continue
        block = [lines[index]]; index += 1
        while index < len(lines):
            block.append(lines[index])
            if ")" in lines[index]:
                index += 1; break
            index += 1
        tag_match = next(re.search(r"\b(\d+)\s+test\.", line) for line in block
                         if re.search(r"\b(\d+)\s+test\.", line))
        signature_identity = (int(match.group(1)), int(tag_match.group(1)))
        if signature_identity in keep:
            result.extend(block)
    actual_count = sum(bool(re.search(r"\bRRSIG\s+DNSKEY\s+", line)) for line in result)
    if actual_count != len(keep):
        raise SystemExit(f"{name}: selected {len(keep)} signatures but wrote {actual_count}")
    zone = root / f"{name}.zone"
    zone.write_text("".join(result))
    digest = hashlib.sha256(zone.read_bytes()).hexdigest()
    (root / f"{name}.sha256").write_text(digest + "\n")
    print(f"fixture={name} dnskey_signatures={actual_count} sha256={digest}")
(root / "single-signature-removed.txt").write_text("".join(name + "\n" for name in single_signature_removed))
(root / "key-tags.json").write_text(json.dumps(ksk_tags, sort_keys=True) + "\n")
print(f"ed448_anchor_key_tag={anchor_tag}")
PY

awk '{print $1, 300, "IN", $3, $4, $5, $6, $7}' "$WORK_DIR/anchor.ds" > "$WORK_DIR/unbound.anchor"
python3 - "$WORK_DIR/full.zone" "$WORK_DIR/delv.anchor" <<'PY'
from pathlib import Path
import re
import sys

zone = Path(sys.argv[1]).read_text()
matches = re.findall(
    r"(?m)^\s*300\s+DNSKEY\s+257\s+3\s+16\s*\(\s*([\s\S]*?)\s*\)",
    zone,
)
if len(matches) != 1:
    raise SystemExit(f"expected one Ed448 KSK DNSKEY in signed zone, found {len(matches)}")
public_key = "".join(matches[0].split())
Path(sys.argv[2]).write_text(
    f'trust-anchors {{\n  test. static-key 257 3 16 "{public_key}";\n}};\n'
)
PY
anchor_record="$(cat "$WORK_DIR/unbound.anchor")"
docker network create --internal "$NETWORK" >/dev/null
printf 'source_commit=%s\nbind_image=%s\nunbound_image=%s\nunbound_older_image=%s\nknot_image=%s\n' "$(git -C "$ROOT_DIR" rev-parse HEAD)" "$BIND_IMAGE" "$UNBOUND_IMAGE" "$UNBOUND_OLDER_IMAGE" "$KNOT_IMAGE"

run_case() {
  local fixture="$1" signatures="$2" expected="$3" image="${4:-$UNBOUND_IMAGE}" bind_ip unbound_ip result logs unbound_platform version
  unbound_platform="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")"
  version='1.26.2'
  if [[ "$image" == *'1.26.1-0'* ]]; then version='1.26.1'; fi
  local named_config="$WORK_DIR/named-${fixture}.conf"
  docker rm -f "$UNBOUND_NAME" "$KNOT_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  cat > "$named_config" <<EOF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "test." { type master; file "/work/${fixture}.zone"; };
EOF
  docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/named-${fixture}.conf" >/dev/null
  bind_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"
  local authority_ready=0 authority_response=''
  for _ in $(seq 1 30); do
    authority_response="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$bind_ip" www.test A +norecurse +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
    if grep -Eq 'status: NOERROR' <<< "$authority_response" \
      && grep -Eq 'flags:.*[[:space:]]aa([[:space:];]|$)' <<< "$authority_response"; then
      authority_ready=1
      break
    fi
    sleep 0.2
  done
  if (( authority_ready == 0 )); then
    printf '%s\n' "$authority_response" >&2
    docker logs "$BIND_NAME" >&2 || true
    echo "pinned BIND authority did not become ready" >&2
    return 1
  fi
  cat > "$WORK_DIR/unbound.conf" <<EOF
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
  local-zone: "test." nodefault
  trust-anchor: "$anchor_record"
forward-zone:
  name: "test."
  forward-addr: ${bind_ip}@53
  forward-tcp-upstream: no
  forward-first: no
EOF
  docker run --platform "$unbound_platform" -d --name "$UNBOUND_NAME" --network "$NETWORK" \
    -v "$WORK_DIR:/conf:ro" --entrypoint unbound "$image" -d -c /conf/unbound.conf >/dev/null
  unbound_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_NAME")"
  result=''
  for _ in $(seq 1 30); do
    result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$unbound_ip" www.test A +dnssec +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
    if [[ "$result" == *'status:'* ]]; then break; fi
    sleep 0.2
  done
  logs="$(docker logs "$UNBOUND_NAME" 2>&1)"
  printf '%s\n' "$result" > "$WORK_DIR/${fixture}.unbound-${version}.result"
  printf '%s\n' "$logs" > "$WORK_DIR/${fixture}.unbound-${version}.log"
  if [[ "$expected" == VARIABLE ]]; then
    if grep -Eq 'status: SERVFAIL' <<< "$result" \
      && grep -Fq 'signature for expected key and algorithm missing' <<< "$logs"; then
      printf 'OBSERVED Unbound %s SERVFAIL for %s (%s DNSKEY signatures)\n' "$version" "$fixture" "$signatures"
    elif grep -Eq 'status: NOERROR' <<< "$result" \
      && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$result"; then
      printf 'OBSERVED Unbound %s NOERROR+AD for %s (%s DNSKEY signatures)\n' "$version" "$fixture" "$signatures"
    else
      printf '%s\n' "$result" "$logs" >&2
      return 1
    fi
  elif [[ "$expected" == SERVFAIL ]]; then
    grep -Eq 'status: SERVFAIL' <<< "$result" || { printf '%s\n' "$result" "$logs" >&2; return 1; }
    grep -Fq 'signature for expected key and algorithm missing' <<< "$logs" || { printf '%s\n' "$logs" >&2; return 1; }
    printf 'OBSERVED Unbound %s SERVFAIL for %s (%s DNSKEY signatures)\n' "$version" "$fixture" "$signatures"
  else
    grep -Eq 'status: NOERROR' <<< "$result" || { printf '%s\n' "$result" "$logs" >&2; return 1; }
    grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$result" || { printf '%s\n' "$result" >&2; return 1; }
    printf 'PASS Unbound %s validates %s (%s DNSKEY signatures), AD set\n' "$version" "$fixture" "$signatures"
  fi
  docker rm -f "$UNBOUND_NAME" "$BIND_NAME" >/dev/null
}

run_case full-10 10 SERVFAIL
run_case full-10 10 SERVFAIL "$UNBOUND_OLDER_IMAGE"
run_case nine 9 VARIABLE
run_case eight-all-five 8 NOERROR
run_case five-all-five 5 NOERROR
while IFS= read -r fixture; do
  run_case "$fixture" 9 VARIABLE
done < "$WORK_DIR/single-signature-removed.txt"
run_case minus-ed448-zsk 9 VARIABLE "$UNBOUND_OLDER_IMAGE"


validate_with_bind_and_knot() {
  local fixture="$1" bind_ip authority_response authority_ready=0 delv_result knot_result knot_ready=0
  local named_config="$WORK_DIR/named-${fixture}-validators.conf"
  local knot_config="$WORK_DIR/knot-${fixture}.yaml"
  docker rm -f "$KNOT_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  cat > "$named_config" <<EOF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "test." { type master; file "/work/${fixture}.zone"; };
EOF
  docker run --platform linux/amd64 -d --name "$BIND_NAME" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/named-${fixture}-validators.conf" >/dev/null
  bind_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$BIND_NAME")"
  for _ in $(seq 1 30); do
    authority_response="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" "@$bind_ip" www.test A +norecurse +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
    if grep -Eq 'status: NOERROR' <<< "$authority_response" \
      && grep -Eq 'flags:.*[[:space:]]aa([[:space:];]|$)' <<< "$authority_response"; then
      authority_ready=1
      break
    fi
    sleep 0.2
  done
  if (( authority_ready == 0 )); then
    printf '%s\n' "$authority_response" >&2
    docker logs "$BIND_NAME" >&2 || true
    echo "pinned BIND authority did not become ready for $fixture" >&2
    return 1
  fi
  delv_result="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" --entrypoint /usr/bin/delv "$BIND_IMAGE" \
    -a /work/delv.anchor +root=test. "@$BIND_NAME" www.test A 2>&1)"
  printf '%s\n' "$delv_result" > "$WORK_DIR/${fixture}.delv.result"
  grep -Fq '; fully validated' <<< "$delv_result" || {
    printf '%s\n' "$delv_result" >&2
    echo "BIND delv did not validate $fixture with the Ed448 DNSKEY anchor" >&2
    return 1
  }
  cat > "$WORK_DIR/knot-trust-anchor.key" <<EOF
test. 300 IN DS $(awk '{print $5, $6, $7, $8}' "$WORK_DIR/unbound.anchor")
EOF
  cat > "$knot_config" <<EOF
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
  chmod 644 "$knot_config" "$WORK_DIR/knot-trust-anchor.key"
  docker run -d --name "$KNOT_NAME" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" \
    -v "$knot_config:/etc/knot-resolver/config.yaml:ro" \
    "$KNOT_IMAGE" >/dev/null
  knot_result=''
  for _ in $(seq 1 30); do
    knot_result="$(docker run --rm --network "$NETWORK" --entrypoint /usr/bin/dig \
      "$BIND_IMAGE" "@$KNOT_NAME" -p 5053 www.test A +dnssec +time=1 +tries=1 \
      +noall +comments +answer 2>&1 || true)"
    if grep -Eq 'status: NOERROR' <<< "$knot_result" \
      && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$knot_result"; then
      knot_ready=1
      break
    fi
    sleep 0.2
  done
  if (( knot_ready == 0 )); then
    printf '%s\n' "$knot_result" >&2
    docker logs "$KNOT_NAME" >&2 || true
    echo "Knot did not validate $fixture with the Ed448 DS anchor" >&2
    return 1
  fi
  printf '%s\n' "$knot_result" > "$WORK_DIR/${fixture}.knot.result"
  docker logs "$KNOT_NAME" > "$WORK_DIR/${fixture}.knot.log" 2>&1 || true
  printf 'PASS BIND delv and Knot validate %s with the Ed448 anchor\n' "$fixture"
  docker rm -f "$KNOT_NAME" "$BIND_NAME" >/dev/null
}

validate_with_bind_and_knot full-10
validate_with_bind_and_knot minus-ed448-zsk
