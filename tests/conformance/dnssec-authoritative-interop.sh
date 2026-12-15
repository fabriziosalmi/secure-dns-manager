#!/usr/bin/env bash
set -Eeuo pipefail

# Offline authoritative DNSSEC interoperability test. BIND signs deterministic
# local .test zones; rDNS serves them in isolated containers; BIND delv and
# Unbound independently validate responses without contacting public DNS.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
KNOT_IMAGE="cznic/knot-resolver@sha256:66196740085002980323169ebfe3d1f6c0d360770aa8ca0d81b45cbaf1206f7f"
# The default fixture includes legacy RSA/SHA-1 and NSEC3-only signatures;
# keep Unbound's baseline on algorithms validated against that mixed fixture.
# The modern-algorithm Unbound matrix runs separately without legacy signatures.
read -r -a UNBOUND_ALGORITHMS <<< "${RDNS_UNBOUND_ALGORITHMS:-8 10}"
read -r -a SIGNING_ALGORITHMS <<< "${RDNS_DNSSEC_ALGORITHMS:-5 7 8 10 13 14 15 16}"
UNBOUND_UPSTREAM="${RDNS_UNBOUND_UPSTREAM:-rdns}"
UNBOUND_ITER_SCRUB_RRSIG="${RDNS_UNBOUND_ITER_SCRUB_RRSIG:-default}"
INCLUDE_ED448_NSEC3="${RDNS_INCLUDE_ED448_NSEC3:-0}"
REFERRAL_NS_COUNT="${RDNS_DNSSEC_REFERRAL_NS_COUNT:-1}"
DELV_TIMEOUT_SECONDS="${RDNS_DNSSEC_DELV_TIMEOUT_SECONDS:-20}"
REFERRAL_UDP_BUDGETS="${RDNS_DNSSEC_REFERRAL_UDP_BUDGETS:-1232}"
IFS=, read -r -a REFERRAL_UDP_BUDGET_ARRAY <<< "$REFERRAL_UDP_BUDGETS"
if [[ ! "$REFERRAL_NS_COUNT" =~ ^[1-9][0-9]*$ ]] || (( REFERRAL_NS_COUNT > 32 )); then
  echo "RDNS_DNSSEC_REFERRAL_NS_COUNT must be between 1 and 32" >&2
  exit 2
fi
if [[ ! "$DELV_TIMEOUT_SECONDS" =~ ^[1-9][0-9]*$ ]] || (( DELV_TIMEOUT_SECONDS > 120 )); then
  echo "RDNS_DNSSEC_DELV_TIMEOUT_SECONDS must be between 1 and 120" >&2
  exit 2
fi
previous_budget=0
for budget in "${REFERRAL_UDP_BUDGET_ARRAY[@]}"; do
  if [[ ! "$budget" =~ ^[0-9]+$ ]] || (( budget < 512 || budget > 1232 || budget <= previous_budget )); then
    echo "RDNS_DNSSEC_REFERRAL_UDP_BUDGETS must be ascending unique values from 512 to 1232" >&2
    exit 2
  fi
  previous_budget=$budget
done
IS_NSEC3=0
[[ "$UNBOUND_UPSTREAM" == rdns-nsec3* ]] && IS_NSEC3=1
NSEC3_OPTOUT=0
[[ "$UNBOUND_UPSTREAM" == rdns-nsec3 ]] && NSEC3_OPTOUT=1
case "$UNBOUND_ITER_SCRUB_RRSIG" in
  default|8|10|16) ;;
  *) echo "RDNS_UNBOUND_ITER_SCRUB_RRSIG must be default, 8, 10, or 16" >&2; exit 2 ;;
esac
if [[ "$UNBOUND_UPSTREAM" != rdns && "$UNBOUND_UPSTREAM" != rdns-nsec3 && "$UNBOUND_UPSTREAM" != rdns-nsec3-nonoptout && "$UNBOUND_UPSTREAM" != bind ]]; then
  echo "RDNS_UNBOUND_UPSTREAM must be rdns, rdns-nsec3, rdns-nsec3-nonoptout, or bind" >&2
  exit 1
fi
if [[ "$INCLUDE_ED448_NSEC3" != 0 && "$INCLUDE_ED448_NSEC3" != 1 ]]; then
  echo "RDNS_INCLUDE_ED448_NSEC3 must be 0 or 1" >&2
  exit 1
fi
if [[ "$IS_NSEC3" == 1 && "$INCLUDE_ED448_NSEC3" != 1 ]]; then
  echo "$UNBOUND_UPSTREAM requires RDNS_INCLUDE_ED448_NSEC3=1" >&2
  exit 1
fi
for algorithm in "${UNBOUND_ALGORITHMS[@]}"; do
  if [[ ! " ${SIGNING_ALGORITHMS[*]} " =~ " ${algorithm} " ]]; then
    echo "Unbound algorithm $algorithm is absent from the signed fixture" >&2
    exit 1
  fi
done
IMAGE="rdns-dnssec-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi
NETWORK="rdns-dnssec-conformance-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dnssec-conformance.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"
NAMES=(rdns-dnssec-nsec-$$ rdns-dnssec-nsec3-$$ bind-dnssec-nsec-$$ bind-dnssec-nsec3-$$ unbound-dnssec-$$ bind-dnssec-child-$$ rdns-dnssec-knot-parent-$$ knot-dnssec-$$)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    for name in "${NAMES[@]}"; do
      echo "=== logs: $name ===" >&2
      docker logs "$name" 2>&1 || true
    done
  fi
  for name in "${NAMES[@]}"; do
    docker rm -f "$name" >/dev/null 2>&1 || true
  done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( OWN_IMAGE == 1 )); then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  if (( exit_code != 0 )) && [[ -n "${RDNS_DNSSEC_ARTIFACT_DIR:-}" ]]; then
    if [[ -e "$RDNS_DNSSEC_ARTIFACT_DIR" ]]; then
      echo "Refusing to overwrite DNSSEC artifact directory: $RDNS_DNSSEC_ARTIFACT_DIR" >&2
    else
      find "$WORK_DIR" -type f -name '*.private' -delete
      mkdir -p "$(dirname "$RDNS_DNSSEC_ARTIFACT_DIR")"
      cp -R "$WORK_DIR" "$RDNS_DNSSEC_ARTIFACT_DIR"
      echo "dnssec_failure_artifacts=$RDNS_DNSSEC_ARTIFACT_DIR" >&2
    fi
  fi
  rm -rf "$WORK_DIR" 2>/dev/null || {
    docker run --platform linux/amd64 --rm -v "$WORK_DIR:/work" --entrypoint /bin/sh "$BIND_IMAGE" \
      -c 'rm -rf /work/* /work/.[!.]* /work/..?*' >/dev/null 2>&1 || true
    rm -rf "$WORK_DIR" >/dev/null 2>&1 || true
  }
  exit "$exit_code"
}
trap cleanup EXIT

cat > "$WORK_DIR/run-metadata.txt" <<EOF
source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)
signing_algorithms=${SIGNING_ALGORITHMS[*]}
unbound_algorithms=${UNBOUND_ALGORITHMS[*]}
unbound_upstream=${RDNS_UNBOUND_UPSTREAM:-rdns}
unbound_iter_scrub_rrsig=$UNBOUND_ITER_SCRUB_RRSIG
referral_ns_count=$REFERRAL_NS_COUNT
referral_udp_budgets=$REFERRAL_UDP_BUDGETS
delv_timeout_seconds=$DELV_TIMEOUT_SECONDS
bind_image=$BIND_IMAGE
unbound_image=$UNBOUND_IMAGE@$UNBOUND_IMAGE_DIGEST
EOF

UNBOUND_REF="madnuttah/unbound@${UNBOUND_IMAGE_DIGEST}"
if ! docker image inspect "$UNBOUND_IMAGE" >/dev/null 2>&1; then
  docker pull "$UNBOUND_REF" >/dev/null
  docker tag "$UNBOUND_REF" "$UNBOUND_IMAGE"
fi
UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match the pinned test image" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi
if ! docker image inspect "$KNOT_IMAGE" >/dev/null 2>&1; then
  docker pull "$KNOT_IMAGE" >/dev/null
fi
KNOT_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$KNOT_IMAGE")"
if [[ "$KNOT_REPO_DIGESTS" != *"${KNOT_IMAGE##*@}"* ]]; then
  echo "Cached Knot Resolver image digest does not match the pinned test image" >&2
  echo "expected=${KNOT_IMAGE##*@} actual=$KNOT_REPO_DIGESTS" >&2
  exit 1
fi
if ! docker image inspect "$BIND_IMAGE" >/dev/null 2>&1; then
  docker pull --platform linux/amd64 "$BIND_IMAGE" >/dev/null
fi

mkdir -p "$WORK_DIR/zones/nsec" "$WORK_DIR/zones_nsec3" "$WORK_DIR/child"
python3 - "$WORK_DIR/db.test" "$WORK_DIR/child/db.child" "$REFERRAL_NS_COUNT" <<'PYZONES'
from pathlib import Path
import sys
parent_path, child_path = map(Path, sys.argv[1:3])
count = int(sys.argv[3])
parent = [
    "$ORIGIN test.", "$TTL 300",
    "@ 3600 IN SOA ns.test. hostmaster.test. 2026102701 3600 900 604800 300",
    "@ IN NS ns.test.", "ns IN A 192.0.2.53", "www IN A 192.0.2.80",
    "mail IN MX 10 mail.test.", "mail IN A 192.0.2.25",
    "_alias IN CNAME www.test.", '_txt IN TXT "independent BIND DNSSEC fixture"',
    "*.wild IN A 192.0.2.200",
    "deep.ent IN A 192.0.2.201",
    "sub.*.wcard IN A 192.0.2.202",
]
child = [
    "$ORIGIN child.test.", "$TTL 300",
    "@ IN SOA ns01.child.test. hostmaster.child.test. 2026102901 3600 900 604800 300",
    "www IN A 192.0.2.99",
]
for index in range(1, count + 1):
    name = f"ns{index:02}.child"
    parent.extend((f"child IN NS {name}.test.", f"{name} IN A 198.18.0.54"))
    child.extend((f"@ IN NS {name}.test.", f"{name.split('.')[0]} IN A 198.18.0.54"))
parent_path.write_text("\n".join(parent) + "\n")
child_path.write_text("\n".join(child) + "\n")
PYZONES

docker run --platform linux/amd64 --rm \
  -e RDNS_DNSSEC_ALGORITHMS="${SIGNING_ALGORITHMS[*]}" \
  -e RDNS_NSEC3_OPTOUT="$NSEC3_OPTOUT" \
  -e RDNS_INCLUDE_ED448_NSEC3="$INCLUDE_ED448_NSEC3" \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    for number in $RDNS_DNSSEC_ALGORITHMS; do
      case "$number" in
        5) algorithm=RSASHA1 ;;
        7) algorithm=NSEC3RSASHA1 ;;
        8) algorithm=RSASHA256 ;;
        10) algorithm=RSASHA512 ;;
        13) algorithm=ECDSAP256SHA256 ;;
        14) algorithm=ECDSAP384SHA384 ;;
        15) algorithm=ED25519 ;;
        16) algorithm=ED448 ;;
        *) echo "unsupported DNSSEC algorithm $number" >&2; exit 1 ;;
      esac
      if [ "$number" = 7 ]; then
        dnssec-keygen -q -3 -a "$algorithm" -n ZONE -f KSK test.
        dnssec-keygen -q -3 -a "$algorithm" -n ZONE test.
      else
        dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK test.
        dnssec-keygen -q -a "$algorithm" -n ZONE test.
      fi
    done
    mkdir -p /work/zones_nsec3/keys
    for number in $RDNS_DNSSEC_ALGORITHMS; do
      case "$number" in
        5) continue ;;
        16) [ "$RDNS_INCLUDE_ED448_NSEC3" = 1 ] || continue ;;
      esac
      padded="$(printf "%03d" "$number")"
      for key in /work/Ktest.+"$padded"+*; do
        cp "$key" /work/zones_nsec3/keys/
      done
    done
    dnssec-signzone -S -K /work -o test. -f /work/zones/nsec/test.zone /work/db.test
    if [ "$RDNS_NSEC3_OPTOUT" = 1 ]; then
      dnssec-signzone -3 DEADBEEF -A -S -K /work/zones_nsec3/keys -o test. -f /work/zones_nsec3/test.zone /work/db.test
    else
      dnssec-signzone -3 DEADBEEF -S -K /work/zones_nsec3/keys -o test. -f /work/zones_nsec3/test.zone /work/db.test
    fi
    chmod -R a+rwX /work
  '

python3 - "$WORK_DIR" "${SIGNING_ALGORITHMS[*]}" <<'PY'
from pathlib import Path
import base64
import hashlib
import os
import struct
import sys

root = Path(sys.argv[1])
unbound_edns_buffer_size = int(os.environ.get("RDNS_UNBOUND_EDNS_BUFFER_SIZE", "1232"))
unbound_forward_tcp = "yes" if os.environ.get("RDNS_UNBOUND_TCP_UPSTREAM") == "1" else "no"
unbound_val_log_level = int(os.environ.get("RDNS_UNBOUND_VAL_LOG_LEVEL", "2"))
expected_algorithms = {int(value) for value in sys.argv[2].split()}
unbound_iter_scrub_rrsig = os.environ.get("RDNS_UNBOUND_ITER_SCRUB_RRSIG", "default")
anchors = {}
unbound_anchors = {}
for key_file in root.glob("Ktest.+*.key"):
    lines = key_file.read_text().splitlines()
    index = next((i for i, line in enumerate(lines) if " DNSKEY 257 " in line), None)
    if index is None:
        continue
    tokens = lines[index].split()
    algorithm = int(tokens[5])
    public_key = "".join("".join(line.split()[6:]) for line in lines[index:])
    anchors[algorithm] = (
        f'  "{tokens[0]}" static-key {tokens[3]} {tokens[4]} '
        f'{tokens[5]} "{public_key}";'
    )
    dnskey_rdata = struct.pack("!HBB", int(tokens[3]), int(tokens[4]), algorithm)
    dnskey_rdata += base64.b64decode(public_key)
    key_tag_sum = sum(
        octet << (8 if index % 2 == 0 else 0)
        for index, octet in enumerate(dnskey_rdata)
    )
    key_tag_sum += (key_tag_sum >> 16) & 0xFFFF
    key_tag = key_tag_sum & 0xFFFF
    owner_wire = b"\x04test\x00"
    ds_digest = hashlib.sha256(owner_wire + dnskey_rdata).hexdigest().upper()
    unbound_anchors[algorithm] = (
        f'  trust-anchor: "{tokens[0]} IN DS {key_tag} {algorithm} 2 {ds_digest}"'
    )
if set(anchors) != expected_algorithms:
    raise SystemExit(f"expected DNSKEY trust anchors for algorithms {sorted(expected_algorithms)}; got {sorted(anchors)}")
(root / "anchor.conf").write_text("trust-anchors {\n" + "\n".join(anchors.values()) + "\n};\n")
for algorithm, anchor in anchors.items():
    (root / f"anchor-{algorithm}.conf").write_text(f"trust-anchors {{\n{anchor}\n}};\n")
for algorithm, anchor in unbound_anchors.items():
    forwarder = "UNBOUND_FORWARDER_PLACEHOLDER"
    iter_scrub_rrsig = (
        "" if unbound_iter_scrub_rrsig == "default"
        else f"  iter-scrub-rrsig: {unbound_iter_scrub_rrsig}\n"
    )
    config = f'''server:
  interface: 0.0.0.0
  port: 53
  do-ip4: yes
  do-ip6: no
  username: ""
  chroot: ""
  use-syslog: no
  edns-buffer-size: {unbound_edns_buffer_size}
  access-control: 0.0.0.0/0 allow
  local-zone: "test." nodefault
  val-log-level: {unbound_val_log_level}
{iter_scrub_rrsig}{anchor}

forward-zone:
  name: "test."
  forward-addr: {forwarder}
  forward-tcp-upstream: {unbound_forward_tcp}
  forward-first: no
'''
    (root / f"unbound-anchor-{algorithm}.conf").write_text(config)
    stub_config = config.replace(
        f'''forward-zone:
  name: "test."
  forward-addr: {forwarder}
  forward-tcp-upstream: {unbound_forward_tcp}
  forward-first: no
''',
        '''stub-zone:
  name: "test."
  stub-addr: UNBOUND_STUB_PLACEHOLDER
''',
    )
    (root / f"unbound-stub-{algorithm}.conf").write_text(stub_config)

zone_material = [root / "db.test", root / "child/db.child", root / "zones/nsec/test.zone", root / "zones_nsec3/test.zone"]
import hashlib
digest = hashlib.sha256()
for path in sorted(zone_material):
    digest.update(path.relative_to(root).as_posix().encode())
    digest.update(b"\0")
    digest.update(path.read_bytes())
print(f"fixture_sha256={digest.hexdigest()}")
PY

cat > "$WORK_DIR/rdns.toml" <<'CONFIG'
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-dnssec-conformance.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
[control]
socket = "/tmp/rdns-dnssec-conformance.sock"
[logging]
level = "info"
format = "text"
[security]
sandbox = false
CONFIG

cat > "$WORK_DIR/named-nsec.conf" <<'CONFIG'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; check-names master ignore; };
zone "test" { type master; file "/work/zones/nsec/test.zone"; };
CONFIG
cat > "$WORK_DIR/named-nsec3.conf" <<'CONFIG'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; check-names master ignore; };
zone "test" { type master; file "/work/zones_nsec3/test.zone"; };
CONFIG
cat > "$WORK_DIR/named-child.conf" <<'CONFIG'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; dnssec-validation no; querylog yes; };
zone "child.test" { type master; file "/work/child/db.child"; };
CONFIG

chmod 0755 "$WORK_DIR" "$WORK_DIR/zones" "$WORK_DIR/zones/nsec" "$WORK_DIR/zones_nsec3" "$WORK_DIR/child"
chmod 0644 "$WORK_DIR"/rdns.toml "$WORK_DIR"/named-*.conf "$WORK_DIR"/unbound-*.conf "$WORK_DIR"/anchor*.conf
if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR"
fi
docker network create --internal --subnet 198.18.0.0/24 "$NETWORK" >/dev/null
docker run -d --name "${NAMES[0]}" --network "$NETWORK" \
  -v "$WORK_DIR/zones/nsec:/etc/rdns/zones:ro" -v "$WORK_DIR/rdns.toml:/run/rdns.toml:ro" \
  "$IMAGE" --config /run/rdns.toml >/dev/null
docker run -d --name "${NAMES[1]}" --network "$NETWORK" \
  -v "$WORK_DIR/zones_nsec3:/etc/rdns/zones:ro" -v "$WORK_DIR/rdns.toml:/run/rdns.toml:ro" \
  "$IMAGE" --config /run/rdns.toml >/dev/null
docker run --platform linux/amd64 -d --name "${NAMES[2]}" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -c /work/named-nsec.conf -g >/dev/null
docker run --platform linux/amd64 -d --name "${NAMES[3]}" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -c /work/named-nsec3.conf -g >/dev/null
docker run --platform linux/amd64 -d --name "${NAMES[5]}" --network "$NETWORK" --ip 198.18.0.54 \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -c /work/named-child.conf -g >/dev/null

for target_port in "${NAMES[0]}:1053" "${NAMES[1]}:1053" "${NAMES[2]}:53" "${NAMES[3]}:53"; do
  target="${target_port%%:*}"
  port="${target_port##*:}"
  ready=0
  for attempt in {1..30}; do
    if [[ "$(docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
      @"$target" -p "$port" www.test A +time=1 +tries=1 +short 2>/dev/null | head -n1)" == "192.0.2.80" ]]; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    echo "authoritative container $target:$port did not become ready" >&2
    exit 1
  fi
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "rdns_image=$IMAGE"
echo "bind_image=$BIND_IMAGE"
echo "unbound_image=$UNBOUND_IMAGE"
echo "unbound_image_digest=$UNBOUND_IMAGE_DIGEST"
echo "knot_image=$KNOT_IMAGE"
echo "unbound_iter_scrub_rrsig=$UNBOUND_ITER_SCRUB_RRSIG"
echo "bind_version=$(docker run --platform linux/amd64 --rm "$BIND_IMAGE" -V 2>&1 | head -1)"

if (( REFERRAL_NS_COUNT > 1 )); then
  rr_count() {
    local response="$1" section="$2" rrtype="$3"
    awk -v wanted_section="$section" -v wanted_type="$rrtype" '
      /AUTHORITY SECTION:/ { current="authority"; next }
      /ADDITIONAL SECTION:/ { current="additional"; next }
      /^;;/ { next }
      current == wanted_section && $4 == wanted_type { count++ }
      END { print count+0 }
    ' <<< "$response"
  }
  for pair in 0 1; do
    local_rdns="${NAMES[$pair]}"
    mode=nsec; (( pair == 1 )) && mode=nsec3
    echo "checking signed $mode referral truncation with $REFERRAL_NS_COUNT NS targets"
    for budget in "${REFERRAL_UDP_BUDGET_ARRAY[@]}"; do
      udp_referral="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
        --entrypoint /usr/bin/dig "$BIND_IMAGE" @"$local_rdns" -p 1053 \
        www.child.test A +dnssec +norecurse +ignore "+bufsize=$budget" +time=2 +tries=1 \
        +noall +comments +authority +additional +stats)"
      grep -Eq 'flags:.*[[:space:]]tc([[:space:];]|$)' <<< "$udp_referral"
      udp_ns="$(rr_count "$udp_referral" authority NS)"
      udp_glue="$(rr_count "$udp_referral" additional A)"
      (( udp_ns > 0 && udp_ns <= REFERRAL_NS_COUNT ))
      (( udp_glue <= REFERRAL_NS_COUNT ))
      udp_bytes="$(sed -nE 's/.*MSG SIZE[[:space:]]+rcvd: ([0-9]+).*/\1/p' <<< "$udp_referral" | tail -n1)"
      if [[ ! "$udp_bytes" =~ ^[0-9]+$ ]] || (( udp_bytes > budget )); then
        echo "UDP referral size ${udp_bytes:-missing} exceeds EDNS budget $budget" >&2
        exit 1
      fi
      # A TC=1 UDP response is intentionally incomplete, so its DNSSEC denial
      # RRset and covering RRSIG need not both fit. The complete signed proof is
      # asserted on TCP below.
      echo "PASS signed $mode referral EDNS=$budget: UDP ${udp_bytes}B TC=1 NS=$udp_ns glue=$udp_glue"
    done
    noedns_referral="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" @"$local_rdns" -p 1053 \
      www.child.test A +norecurse +ignore +noedns +time=2 +tries=1 \
      +noall +comments +authority +additional +stats)"
    grep -Eq 'flags:.*[[:space:]]tc([[:space:];]|$)' <<< "$noedns_referral"
    ! grep -Eq '^;; OPT PSEUDOSECTION:' <<< "$noedns_referral"
    noedns_bytes="$(sed -nE 's/.*MSG SIZE[[:space:]]+rcvd: ([0-9]+).*/\1/p' <<< "$noedns_referral" | tail -n1)"
    if [[ ! "$noedns_bytes" =~ ^[0-9]+$ ]] || (( noedns_bytes > 512 )); then
      echo "no-EDNS referral size ${noedns_bytes:-missing} exceeds legacy 512-byte limit" >&2
      exit 1
    fi
    noedns_ns="$(rr_count "$noedns_referral" authority NS)"
    (( noedns_ns > 0 && noedns_ns <= REFERRAL_NS_COUNT ))
    echo "PASS signed $mode referral without EDNS: UDP ${noedns_bytes}B TC=1 NS=$noedns_ns"
    tcp_referral="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
      --entrypoint /usr/bin/dig "$BIND_IMAGE" @"$local_rdns" -p 1053 \
      www.child.test A +dnssec +norecurse +tcp +bufsize=1232 +time=2 +tries=1 \
      +noall +comments +authority +additional)"
    ! grep -Eq 'flags:.*[[:space:]]tc([[:space:];]|$)' <<< "$tcp_referral"
    tcp_ns="$(rr_count "$tcp_referral" authority NS)"
    tcp_glue="$(rr_count "$tcp_referral" additional A)"
    [[ "$tcp_ns" == "$REFERRAL_NS_COUNT" && "$tcp_glue" == "$REFERRAL_NS_COUNT" ]]
    if [[ "$mode" == nsec3 ]]; then
      grep -Eq '[[:space:]]NSEC3[[:space:]]+1[[:space:]]' <<< "$tcp_referral"
      grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]' <<< "$tcp_referral"
    else
      grep -Eq '[[:space:]]NSEC[[:space:]]' <<< "$tcp_referral"
      grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC[[:space:]]' <<< "$tcp_referral"
    fi
    echo "PASS signed $mode referral TCP: TC=0 NS=$tcp_ns glue=$tcp_glue with denial proof"
  done
fi

assert_signed_negative_ttl() {
  local name="$1" type="$2" transport="$3" rrtype="$4" expected="$5"
  local tcp_opt=+notcp output ttl_values expected_status=NOERROR
  [[ "$name" == missing.test ]] && expected_status=NXDOMAIN
  [[ "$transport" == tcp ]] && tcp_opt=+tcp
  output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    --entrypoint /usr/bin/dig "$BIND_IMAGE" @"${NAMES[0]}" -p 1053 \
    "$name" "$type" +dnssec +norecurse +time=2 +tries=1 "$tcp_opt" \
    +noall +comments +answer +authority +ttlid)"
  if ! grep -Fq "status: $expected_status," <<< "$output" \
    || ! grep -Eq '^;; flags: .*([[:space:]])aa([;[:space:]]|$)' <<< "$output"; then
    printf 'Signed DNS response mismatch for %s %s over %s; expected AA/%s; output:\n%s\n' \
      "$name" "$type" "$transport" "$expected_status" "$output" >&2
    return 1
  fi
  ttl_values="$(awk -v rrtype="$rrtype" '
    $4 == "SOA" && rrtype == "SOA" { print $2 }
    $4 == "RRSIG" && $5 == "SOA" && rrtype == "RRSIG SOA" { print $2 }
  ' <<< "$output")"
  if [[ -z "$ttl_values" ]] || ! awk -v expected="$expected" \
    '$1 != expected { failed = 1 } END { exit (NR == 0 || failed) }' \
    <<< "$ttl_values"; then
    printf 'Signed DNS wire TTL mismatch for %s %s over %s, RR %s; expected %s; output:\n%s\n' \
      "$name" "$type" "$transport" "$rrtype" "$expected" "$output" >&2
    return 1
  fi
  echo "PASS signed SOA TTL wire: $name $type $transport $rrtype=$expected"
}

# The fixture is signed by dnssec-signzone above and independently validated
# by delv below. Negative authority SOA and its covering signature must use
# min(SOA TTL, SOA.MINIMUM), while a positive apex SOA keeps its RRset TTL.
assert_signed_negative_ttl missing.test A udp SOA 300
assert_signed_negative_ttl missing.test A udp 'RRSIG SOA' 300
assert_signed_negative_ttl www.test MX udp SOA 300
assert_signed_negative_ttl www.test MX udp 'RRSIG SOA' 300
assert_signed_negative_ttl www.test MX tcp SOA 300
assert_signed_negative_ttl www.test MX tcp 'RRSIG SOA' 300
assert_signed_negative_ttl test. SOA udp SOA 3600
assert_signed_negative_ttl test. SOA udp 'RRSIG SOA' 3600

validate() {
  local target="$1" name="$2" type="$3" transport="${4:-udp}" port="${5:-1053}" anchor="${6:-/work/anchor.conf}"
  local tcp_opt="+notcp"
  [[ "$transport" == tcp ]] && tcp_opt="+tcp"
  local output
  output="$(perl -e 'alarm shift; exec @ARGV' "$DELV_TIMEOUT_SECONDS" docker run --platform linux/amd64 --rm --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" --entrypoint /usr/bin/delv "$BIND_IMAGE" \
    -a "$anchor" -p "$port" @"$target" "$name" "$type" +root=test. "$tcp_opt")" || {
      status=$?
      if (( status == 142 )); then
        echo "delv exceeded ${DELV_TIMEOUT_SECONDS}s deadline: $target $name $type ($transport)" >&2
      fi
      return "$status"
    }
  printf '%s\n' "$output"
  if ! grep -q 'fully validated' <<< "$output"; then
    echo "delv did not report a fully validated result: $target $name $type ($transport)" >&2
    return 1
  fi
}

for pair in 0 1; do
  local_rdns="${NAMES[$pair]}"
  reference="${NAMES[$((pair + 2))]}"
  is_optout_pair=0
  if (( pair == 1 && NSEC3_OPTOUT == 1 )); then
    is_optout_pair=1
  fi
  validate "$local_rdns" www.test A udp
  validate "$local_rdns" mail.test MX tcp
  validate "$local_rdns" _alias.test CNAME udp
  validate "$local_rdns" _txt.test TXT tcp
  validate "$local_rdns" ent.test A tcp
  validate "$local_rdns" www.test AAAA tcp
  validate "$reference" ent.test A tcp 53
  validate "$reference" www.test AAAA tcp 53
  if (( is_optout_pair == 0 )); then
    # NSEC and NSEC3 non-Opt-Out authenticate wildcard expansion, wildcard
    # NODATA, ENT wildcard NODATA (RFC 4592 §4.9), and NXDOMAIN as fully validated.
    validate "$local_rdns" hit.wild.test A udp
    validate "$local_rdns" hit.wild.test AAAA tcp
    validate "$local_rdns" hit.wcard.test A tcp
    validate "$local_rdns" missing.test A udp
    validate "$reference" hit.wild.test A udp 53
    validate "$reference" missing.test A udp 53
  fi
done

# Pin each algorithm independently so a passing mixed-algorithm zone cannot
# hide an unusable signature behind a different supported key.
for algorithm in "${SIGNING_ALGORITHMS[@]}"; do
  echo "validating DNSSEC signature algorithm $algorithm independently"
  if [[ "$algorithm" != 7 && "$IS_NSEC3" != 1 ]]; then
    validate "${NAMES[0]}" www.test A udp 1053 "/work/anchor-$algorithm.conf"
  fi
  if [[ "$algorithm" != 5 && "$algorithm" != 16 && "$IS_NSEC3" != 1 ]]; then
    validate "${NAMES[1]}" missing.test A tcp 1053 "/work/anchor-$algorithm.conf"
  fi
  if [[ "$algorithm" == 16 ]]; then
    validate "${NAMES[0]}" missing.test A tcp 1053 "/work/anchor-$algorithm.conf"
  fi
done

if [[ "$UNBOUND_UPSTREAM" == bind ]]; then
  UNBOUND_FORWARDER="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${NAMES[2]}")@53"
  UNBOUND_RDNS_NAME="${NAMES[0]}"
  UNBOUND_RDNS_PORT=1053
elif [[ "$IS_NSEC3" == 1 ]]; then
  UNBOUND_FORWARDER="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${NAMES[1]}")@1053"
  UNBOUND_RDNS_NAME="${NAMES[1]}"
  UNBOUND_RDNS_PORT=1053
else
  UNBOUND_FORWARDER="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${NAMES[0]}")@1053"
  UNBOUND_RDNS_NAME="${NAMES[0]}"
  UNBOUND_RDNS_PORT=1053
fi
for algorithm in "${UNBOUND_ALGORITHMS[@]}"; do
  config="$WORK_DIR/unbound-anchor-$algorithm.conf"
  sed "s|UNBOUND_FORWARDER_PLACEHOLDER|$UNBOUND_FORWARDER|" "$config" > "$WORK_DIR/unbound-active.conf"
  docker run --platform "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$UNBOUND_IMAGE")" \
    -d --name "${NAMES[4]}" --network "$NETWORK" \
    -v "$WORK_DIR:/work:ro" --entrypoint unbound "$UNBOUND_IMAGE" \
    -d -c /work/unbound-active.conf >/dev/null

  query_names=(www.test hit.wild.test ent.test hit.wcard.test missing.test child.test)
  for query_name in "${query_names[@]}"; do
    expected_proof=""
    expect_ad=1
    if [[ "$query_name" == www.test ]]; then
      query_type=A
      expected_status=NOERROR
      expected_rrsig="RRSIG[[:space:]]+A[[:space:]]+$algorithm([[:space:]]|$)"
    elif [[ "$query_name" == hit.wild.test ]]; then
      query_type=A
      expected_status=NOERROR
      expected_rrsig="RRSIG[[:space:]]+A[[:space:]]+$algorithm([[:space:]]|$)"
      expected_proof='^hit\.wild\.test\..*[[:space:]]A[[:space:]]192\.0\.2\.200([[:space:]]|$)'
      # RFC 5155 §9.2: under NSEC3 Opt-Out, a wildcard answer whose closer-match
      # denial is covered by an Opt-Out NSEC3 span validates as Insecure (AD=0).
      if (( NSEC3_OPTOUT == 1 )); then
        expect_ad=0
      fi
    elif [[ "$query_name" == ent.test ]]; then
      query_type=A
      expected_status=NOERROR
      if [[ "$IS_NSEC3" == 1 ]]; then
        expected_rrsig="RRSIG[[:space:]]+NSEC3[[:space:]]+$algorithm([[:space:]]|$)"
      else
        expected_rrsig="RRSIG[[:space:]]+NSEC[[:space:]]+$algorithm([[:space:]]|$)"
      fi
    elif [[ "$query_name" == hit.wcard.test ]]; then
      query_type=A
      expected_status=NOERROR
      if [[ "$IS_NSEC3" == 1 ]]; then
        expected_rrsig="RRSIG[[:space:]]+NSEC3[[:space:]]+$algorithm([[:space:]]|$)"
      else
        expected_rrsig="RRSIG[[:space:]]+NSEC[[:space:]]+$algorithm([[:space:]]|$)"
      fi
      if (( NSEC3_OPTOUT == 1 )); then
        expect_ad=0
      fi
    elif [[ "$query_name" == child.test ]]; then
      query_type=DS
      expected_status=NOERROR
      if [[ "$IS_NSEC3" == 1 ]]; then
        expected_rrsig="RRSIG[[:space:]]+NSEC3[[:space:]]+$algorithm([[:space:]]|$)"
        expected_proof="[[:space:]]NSEC3[[:space:]]+1[[:space:]]+$NSEC3_OPTOUT[[:space:]]"
      else
        expected_rrsig="RRSIG[[:space:]]+NSEC[[:space:]]+$algorithm([[:space:]]|$)"
        expected_proof='child\.test\..*[[:space:]]NSEC[[:space:]]'
      fi
      if (( NSEC3_OPTOUT == 1 )); then
        expect_ad=0
      fi
    else
      query_type=A
      expected_status=NXDOMAIN
      if [[ "$IS_NSEC3" == 1 ]]; then
        expected_rrsig="RRSIG[[:space:]]+NSEC3[[:space:]]+$algorithm([[:space:]]|$)"
        if (( NSEC3_OPTOUT == 1 )); then
          expected_proof="[[:space:]]NSEC3[[:space:]]+1[[:space:]]+1[[:space:]]"
          expect_ad=0
        fi
      else
        expected_rrsig="RRSIG[[:space:]]+NSEC[[:space:]]+$algorithm([[:space:]]|$)"
      fi
    fi
    output=""
    ready=0
    for attempt in {1..30}; do
      output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
        --entrypoint /usr/bin/dig "$BIND_IMAGE" "@${NAMES[4]}" "$query_name" "$query_type" \
        +dnssec +time=1 +tries=1 +noall +comments +answer +authority 2>&1 || true)"
      if grep -Eq "status: $expected_status" <<< "$output" \
        && grep -Eq "$expected_rrsig" <<< "$output" \
        && { [[ -z "$expected_proof" ]] || grep -Eq "$expected_proof" <<< "$output"; }; then
        if (( expect_ad == 0 )); then
          if ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output"; then
            ready=1
            break
          fi
        elif grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output"; then
          ready=1
          break
        fi
      fi
      sleep 0.2
    done
    if (( ready == 0 )); then
      printf '%s\n' "$output" >&2
      echo "Unbound failed independent DNSSEC validation for $query_name using algorithm $algorithm" >&2
      docker run --platform linux/amd64 --rm --network "$NETWORK" \
        --entrypoint /usr/bin/dig "$BIND_IMAGE" @"$UNBOUND_RDNS_NAME" -p "$UNBOUND_RDNS_PORT" www.test A \
        +tcp +dnssec +noall +answer 2>/dev/null \
        | rg '(^www\.test\..*[[:space:]]A[[:space:]]|RRSIG[[:space:]]+A[[:space:]])' >&2 || true
      docker run --platform linux/amd64 --rm --network "$NETWORK" \
        --entrypoint /usr/bin/dig "$BIND_IMAGE" @"$UNBOUND_RDNS_NAME" -p "$UNBOUND_RDNS_PORT" test. DNSKEY \
        +tcp +dnssec +noall +answer 2>/dev/null \
        | rg "DNSKEY (256|257) 3 $algorithm |RRSIG (A|DNSKEY) $algorithm " >&2 || true
      docker logs "${NAMES[4]}" 2>&1 | rg -i 'validation failure|failed|bogus|signature|DNSKEY|NSEC' | tail -n 40 >&2 || true
      exit 1
    fi
    if [[ "$query_name" == child.test && "$UNBOUND_UPSTREAM" == rdns-nsec3 ]]; then
      if grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output"; then
        echo "NSEC3 Opt-Out DS absence must classify the unsigned delegation as Insecure" >&2
        printf '%s\n' "$output" >&2
        exit 1
      fi
      echo "PASS Unbound classifies NSEC3 Opt-Out DS absence as Insecure using algorithm $algorithm"
    elif [[ "$query_name" == child.test && "$IS_NSEC3" == 1 ]]; then
      if ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output"; then
        echo "NSEC3 non-Opt-Out DS absence must authenticate as Secure using algorithm $algorithm" >&2
        printf '%s\n' "$output" >&2
        exit 1
      fi
      echo "PASS Unbound authenticates NSEC3 non-Opt-Out DS absence as Secure using algorithm $algorithm"
    elif [[ "$query_name" == child.test ]]; then
      if ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$output"; then
        echo "NSEC DS absence must authenticate as Secure using algorithm $algorithm" >&2
        printf '%s\n' "$output" >&2
        exit 1
      fi
      echo "PASS Unbound authenticates NSEC DS absence as Secure using algorithm $algorithm"
    fi
    echo "PASS Unbound validates $expected_status $query_name with DNSSEC algorithm $algorithm"
  done
  docker rm -f "${NAMES[4]}" >/dev/null
done


if [[ "$IS_NSEC3" == 1 ]]; then
  referral_parent="${NAMES[1]}"
else
  referral_parent="${NAMES[0]}"
fi
referral_parent_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$referral_parent")"
stub_algorithm="${UNBOUND_ALGORITHMS[0]}"
sed "s|UNBOUND_STUB_PLACEHOLDER|$referral_parent_ip@1053|" \
  "$WORK_DIR/unbound-stub-$stub_algorithm.conf" > "$WORK_DIR/unbound-active.conf"
docker run --platform "$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$UNBOUND_IMAGE")" \
  -d --name "${NAMES[4]}" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" --entrypoint unbound "$UNBOUND_IMAGE" \
  -d -c /work/unbound-active.conf >/dev/null

referral_output=""
referral_ready=0
for attempt in {1..30}; do
  referral_output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    --entrypoint /usr/bin/dig "$BIND_IMAGE" @"${NAMES[4]}" www.child.test A \
    +dnssec +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$referral_output" \
    && grep -Eq '^www\.child\.test\..*[[:space:]]A[[:space:]]192\.0\.2\.99([[:space:]]|$)' <<< "$referral_output" \
    && ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$referral_output"; then
    referral_ready=1
    break
  fi
  sleep 0.2
done
if (( referral_ready == 0 )); then
  printf '%s\n' "$referral_output" >&2
  docker logs "${NAMES[4]}" >&2 || true
  docker logs "${NAMES[5]}" >&2 || true
  echo "Unbound did not resolve through the signed parent referral to the unsigned child" >&2
  exit 1
fi
child_logs="$(docker logs "${NAMES[5]}" 2>&1)"
if ! grep -Fq 'query: www.child.test IN A' <<< "$child_logs"; then
  printf '%s\n' "$referral_output" >&2
  printf '%s\n' "$child_logs" >&2
  echo "the unsigned child authority did not receive the recursive A query" >&2
  exit 1
fi
echo "PASS Unbound followed the signed $UNBOUND_UPSTREAM parent referral to the unsigned child and returned its A answer without AD"

# Repeat the referral-to-child walk with Knot Resolver in a fresh process.
# Generate its DS trust anchor from the exact fixture KSK and query the same
# selected signed parent used by Unbound.
KNOT_ALGORITHM="${UNBOUND_ALGORITHMS[0]}"
child_queries_before_knot="$(docker logs "${NAMES[5]}" 2>&1 | grep -Fci 'query: www.child.test IN A' || true)"
if [[ "$IS_NSEC3" == 1 ]]; then
  knot_parent_zone_dir="$WORK_DIR/zones_nsec3"
else
  knot_parent_zone_dir="$WORK_DIR/zones/nsec"
fi
sed -e 's/1053/53/g' -e 's|/tmp/rdns-dnssec-conformance.sock|/tmp/rdns-dnssec-knot-parent.sock|' \
  "$WORK_DIR/rdns.toml" > "$WORK_DIR/knot-parent.toml"
docker run -d --rm --name "${NAMES[6]}" --network "$NETWORK" \
  -v "$knot_parent_zone_dir:/etc/rdns/zones:ro" -v "$WORK_DIR/knot-parent.toml:/run/rdns.toml:ro" \
  "$IMAGE" --config /run/rdns.toml >/dev/null
KNOT_PARENT_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "${NAMES[6]}")"
python3 - "$WORK_DIR" "$KNOT_ALGORITHM" "$KNOT_PARENT_IP" <<'PY'
from pathlib import Path
import base64
import hashlib
import struct
import sys

root = Path(sys.argv[1])
algorithm = int(sys.argv[2])
parent_ip = sys.argv[3]
matches = []
for path in root.glob("Ktest.+*.key"):
    for line in path.read_text().splitlines():
        fields = line.split()
        if len(fields) >= 7 and fields[2] == "DNSKEY" and fields[3] == "257" and int(fields[5]) == algorithm:
            matches.append(fields)
if len(matches) != 1:
    raise SystemExit(f"expected one KSK for Knot algorithm {algorithm}; found {len(matches)}")
fields = matches[0]
rdata = struct.pack("!HBB", int(fields[3]), int(fields[4]), algorithm) + base64.b64decode("".join(fields[6:]))
tag = sum(byte << (8 if index % 2 == 0 else 0) for index, byte in enumerate(rdata))
tag += (tag >> 16) & 0xffff
tag &= 0xffff
digest = hashlib.sha256(b"\x04test\x00" + rdata).hexdigest().upper()
(root / "knot-trust-anchor.key").write_text(f"test. 300 IN DS {tag} {algorithm} 2 {digest}\n")
(root / "knot-config.yaml").write_text(f"""network:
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
      - {parent_ip}
    options:
      authoritative: true
""")
PY
docker run --platform linux/amd64 -d --name "${NAMES[7]}" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" -v "$WORK_DIR/knot-config.yaml:/etc/knot-resolver/config.yaml:ro" \
  "$KNOT_IMAGE" >/dev/null
knot_output=""
knot_ready=0
for attempt in {1..20}; do
  knot_output="$(docker run --platform linux/amd64 --rm --network "$NETWORK" \
    --entrypoint /usr/bin/dig "$BIND_IMAGE" @"${NAMES[7]}" -p 5053 www.child.test A \
    +dnssec +time=1 +tries=1 +noall +comments +answer 2>&1 || true)"
  if grep -Eq 'status: NOERROR' <<< "$knot_output" \
    && grep -Eq '^www\.child\.test\..*[[:space:]]A[[:space:]]192\.0\.2\.99([[:space:]]|$)' <<< "$knot_output" \
    && ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<< "$knot_output"; then
    knot_ready=1
    break
  fi
  sleep 0.5
done
if (( knot_ready == 0 )); then
  printf '%s\n' "$knot_output" >&2
  docker logs "${NAMES[7]}" >&2 || true
  docker logs "${NAMES[5]}" >&2 || true
  echo "Knot Resolver did not follow the signed parent referral to the unsigned child" >&2
  exit 1
fi
knot_child_logs="$(docker logs "${NAMES[5]}" 2>&1)"
child_queries_after_knot="$(grep -Fci 'query: www.child.test IN A' <<< "$knot_child_logs" || true)"
if (( child_queries_after_knot <= child_queries_before_knot )); then
  printf '%s\n' "$knot_output" >&2
  printf '%s\n' "$knot_child_logs" >&2
  echo "Knot Resolver did not increase the unsigned child authority's observed A-query count" >&2
  exit 1
fi
echo "PASS Knot Resolver followed the signed $UNBOUND_UPSTREAM parent referral to the unsigned child using DNSKEY algorithm $KNOT_ALGORITHM and returned A without AD (child queries $child_queries_before_knot -> $child_queries_after_knot)"

echo "DNSSEC authoritative interoperability checks passed."
