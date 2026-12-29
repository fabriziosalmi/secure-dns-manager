#!/usr/bin/env bash
set -Eeuo pipefail

# Replays currently authenticated public root/.com DNSSEC material through
# isolated BIND authorities, then exercises iterative QNAME minimization with
# rDNS's packaged production root anchors. Public DNS is used only to capture
# the signed fixture; the resolver test itself runs on an internal network.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
: "${RDNS_DNSSEC_FORWARDER:?Set RDNS_DNSSEC_FORWARDER to a reachable validating resolver, e.g. 100.100.100.100:53}"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RUN_ID="rdns-qname-prod-anchor-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-test:local"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-prod-anchor.XXXXXX")"
ROOT_CONTAINER="$RUN_ID-root"
COM_CONTAINER="$RUN_ID-com"
TEST_CONTAINER="$RUN_ID-test"
QNAME="rdns-p0-$(date -u +%Y%m%d%H%M%S)-$$.com."
QNAME_LOG="${QNAME%.}"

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

command -v dig >/dev/null || { echo "dig is required" >&2; exit 2; }
mkdir -p "$WORK_DIR/root" "$WORK_DIR/com"

UPSTREAM="${RDNS_DNSSEC_FORWARDER%@*}"
UPSTREAM_HOST="${UPSTREAM%:*}"
UPSTREAM_PORT="${UPSTREAM##*:}"
[[ "$UPSTREAM_PORT" =~ ^[0-9]+$ ]] || { echo "RDNS_DNSSEC_FORWARDER must be host:port" >&2; exit 2; }

capture_answer() {
  local name="$1" type="$2" destination="$3" status="$4"
  local proof
  proof="$(dig +time=5 +tries=1 +dnssec +adflag +noall +comments +answer \
    "@$UPSTREAM_HOST" -p "$UPSTREAM_PORT" "$name" "$type")"
  if ! grep -Eq "status: $status," <<<"$proof"; then
    echo "upstream did not return $status $name $type" >&2
    printf '%s\n' "$proof" >&2
    exit 1
  fi
  dig +time=5 +tries=1 +dnssec +adflag +noall +answer \
    "@$UPSTREAM_HOST" -p "$UPSTREAM_PORT" "$name" "$type" >"$destination"
  [[ -s "$destination" ]] || { echo "empty authenticated answer: $name $type" >&2; exit 1; }
}

capture_authority() {
  local name="$1" type="$2" destination="$3" status="$4"
  local proof
  proof="$(dig +time=5 +tries=1 +dnssec +adflag +noall +comments +authority \
    "@$UPSTREAM_HOST" -p "$UPSTREAM_PORT" "$name" "$type")"
  if ! grep -Eq "status: $status," <<<"$proof"; then
    echo "upstream did not return $status authority for $name $type" >&2
    printf '%s\n' "$proof" >&2
    exit 1
  fi
  sed -n '/^;; AUTHORITY SECTION:/,$p' <<<"$proof" | sed '1d;/^$/d' >"$destination"
  [[ -s "$destination" ]] || { echo "empty authenticated authority: $name $type" >&2; exit 1; }
}

capture_answer . SOA "$WORK_DIR/root/soa.zone" NOERROR
capture_answer . NS "$WORK_DIR/root/ns.zone" NOERROR
capture_answer . NSEC "$WORK_DIR/root/nsec.zone" NOERROR
capture_answer . DNSKEY "$WORK_DIR/root/dnskey.zone" NOERROR
capture_answer com. DS "$WORK_DIR/root/com-ds.zone" NOERROR
capture_answer com. DNSKEY "$WORK_DIR/com/dnskey.zone" NOERROR
capture_answer com. NSEC3PARAM "$WORK_DIR/com/nsec3param.zone" NOERROR
capture_authority "$QNAME" A "$WORK_DIR/com/denial.zone" NXDOMAIN

grep -Eq '[[:space:]]DNSKEY[[:space:]]+257[[:space:]]+3[[:space:]]+8[[:space:]]' "$WORK_DIR/root/dnskey.zone" \
  || { echo "captured root DNSKEY lacks expected RSA/SHA-256 KSK" >&2; exit 1; }
grep -Eq '[[:space:]]RRSIG[[:space:]]+SOA[[:space:]]' "$WORK_DIR/root/soa.zone" \
  || { echo "captured root SOA lacks its live signature" >&2; exit 1; }
grep -Eq '[[:space:]]RRSIG[[:space:]]+NS[[:space:]]' "$WORK_DIR/root/ns.zone" \
  || { echo "captured root NS set lacks its live signature" >&2; exit 1; }
grep -Eq '[[:space:]]NSEC[[:space:]]' "$WORK_DIR/root/nsec.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC[[:space:]]' "$WORK_DIR/root/nsec.zone" \
  || { echo "captured root NSEC lacks its live signature" >&2; exit 1; }
grep -Eq 'RRSIG[[:space:]]+DNSKEY[[:space:]]+8[[:space:]]+0[[:space:]]+172800[[:space:]]' "$WORK_DIR/root/dnskey.zone" \
  && grep -Eq '[[:space:]]38696[[:space:]]+\.' "$WORK_DIR/root/dnskey.zone" \
  || { echo "captured root DNSKEY set is not signed by KSK-2024 (38696)" >&2; exit 1; }
grep -Eq '[[:space:]]DS[[:space:]]+19718[[:space:]]+13[[:space:]]+2[[:space:]]' "$WORK_DIR/root/com-ds.zone" \
  || { echo "captured .com DS is not the expected live delegation digest" >&2; exit 1; }
grep -Eq '[[:space:]]RRSIG[[:space:]]+DS[[:space:]]' "$WORK_DIR/root/com-ds.zone" \
  || { echo "captured .com DS lacks its root signature" >&2; exit 1; }
grep -Eq '[[:space:]]DNSKEY[[:space:]]+257[[:space:]]+3[[:space:]]+13[[:space:]]' "$WORK_DIR/com/dnskey.zone" \
  || { echo "captured .com DNSKEY lacks its ECDSA KSK" >&2; exit 1; }
grep -Eq '[[:space:]]RRSIG[[:space:]]+DNSKEY[[:space:]]' "$WORK_DIR/com/dnskey.zone" \
  || { echo "captured .com DNSKEY set lacks its signature" >&2; exit 1; }
grep -Eq '[[:space:]]NSEC3PARAM[[:space:]]+1[[:space:]]+0[[:space:]]+0[[:space:]]+-' "$WORK_DIR/com/nsec3param.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3PARAM[[:space:]]' "$WORK_DIR/com/nsec3param.zone" \
  || { echo "captured .com NSEC3 parameters lack their signature" >&2; exit 1; }
grep -Eq '[[:space:]]SOA[[:space:]]' "$WORK_DIR/com/denial.zone" \
  && grep -Eq '[[:space:]]NSEC3[[:space:]]' "$WORK_DIR/com/denial.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]' "$WORK_DIR/com/denial.zone" \
  || { echo "captured .com NXDOMAIN lacks SOA/NSEC3 signed denial material" >&2; exit 1; }

cat >"$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
com. IN NS ns.com.
ns.com. IN A 198.18.0.54
ZONE
cat >"$WORK_DIR/root/hints-glue.zone" <<'ZONE'
a.root-servers.net. IN A 198.41.0.4
b.root-servers.net. IN A 170.247.170.2
c.root-servers.net. IN A 192.33.4.12
d.root-servers.net. IN A 199.7.91.13
e.root-servers.net. IN A 192.203.230.10
f.root-servers.net. IN A 192.5.5.241
g.root-servers.net. IN A 192.112.36.4
h.root-servers.net. IN A 198.97.190.53
i.root-servers.net. IN A 192.36.148.17
j.root-servers.net. IN A 192.58.128.30
k.root-servers.net. IN A 193.0.14.129
l.root-servers.net. IN A 199.7.83.42
m.root-servers.net. IN A 202.12.27.33
ZONE
cat "$WORK_DIR/root/soa.zone" "$WORK_DIR/root/ns.zone" "$WORK_DIR/root/nsec.zone" \
  "$WORK_DIR/root/hints-glue.zone" "$WORK_DIR/root/dnskey.zone" \
  "$WORK_DIR/root/com-ds.zone" >>"$WORK_DIR/root/db.root"

cat >"$WORK_DIR/com/db.com" <<'ZONE'
$ORIGIN com.
$TTL 300
@ IN NS ns.com.
ns IN A 198.18.0.54
ZONE
cat "$WORK_DIR/com/dnskey.zone" "$WORK_DIR/com/nsec3param.zone" "$WORK_DIR/com/denial.zone" >>"$WORK_DIR/com/db.com"

cat >"$WORK_DIR/root/named.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type master; file "/work/db.root"; };
CONF
cat >"$WORK_DIR/com/named.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "com." { type master; file "/work/db.com"; };
CONF

docker run --platform linux/amd64 --rm -v "$WORK_DIR:/work" -w /work \
  --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    named-checkzone . /work/root/db.root
    named-checkzone com. /work/com/db.com
  '
docker network create --internal --subnet 198.18.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.18.0.53 \
  -v "$WORK_DIR/root:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$COM_CONTAINER" --network "$NETWORK" --ip 198.18.0.54 \
  -v "$WORK_DIR/com:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

for probe in \
  '198.18.0.53|.|DNSKEY' \
  '198.18.0.53|com.|NS' \
  '198.18.0.53|com.|DS' \
  '198.18.0.54|com.|DNSKEY' \
  "198.18.0.54|$QNAME|A"; do
  server="${probe%%|*}"
  rest="${probe#*|}"
  name="${rest%%|*}"
  type="${rest#*|}"
  answer=""
  for _ in $(seq 1 30); do
    answer="$(docker run --rm --network "$NETWORK" --platform linux/amd64 \
      --entrypoint dig "$BIND_IMAGE" +time=1 +tries=1 +dnssec +norecurse \
      "@$server" "$name" "$type" 2>&1)" || true
    if grep -Eq 'status: (NOERROR|NXDOMAIN),' <<<"$answer"; then
      break
    fi
    sleep 0.2
  done
  if ! grep -Eq 'status: (NOERROR|NXDOMAIN),' <<<"$answer"; then
    echo "BIND authority readiness failed for $server $name $type" >&2
    printf '%s\n' "$answer" >&2
    docker logs "$ROOT_CONTAINER" 2>&1 || true
    docker logs "$COM_CONTAINER" 2>&1 || true
    exit 1
  fi
  echo "PASS BIND authority responds at $server to $name $type"
  if [[ "$type" == A && "$server" == 198.18.0.54 ]]; then
    printf '%s\n' "$answer" | sed -n '/^;; AUTHORITY SECTION:/,$p'
  fi
  if [[ "$name" == . && "$type" == DNSKEY ]] \
    && ! grep -Eq '[[:space:]]RRSIG[[:space:]]+DNSKEY[[:space:]]+8[[:space:]]+0[[:space:]]+172800[[:space:]].*[[:space:]]38696[[:space:]]+\.' <<<"$answer"; then
    echo "BIND omitted the production-anchor-authenticated root DNSKEY signature" >&2
    printf '%s\n' "$answer" >&2
    exit 1
  fi
done

docker build --platform "$HOST_PLATFORM" -f "$ROOT_DIR/tests/conformance/qname-minimization-dnssec-test.Dockerfile" \
  -t "$TEST_IMAGE" "$ROOT_DIR"

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "test_runner_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"
echo "root_anchor_key_tag=38696"
echo "query_name=$QNAME"
shasum -a 256 "$WORK_DIR/root/db.root" "$WORK_DIR/com/db.com"

docker run --rm --name "$TEST_CONTAINER" --network "$NETWORK" --memory=4g --cpus=4 \
  -e RDNS_PRODUCTION_ANCHOR_SERVER=198.18.0.53:53 \
  -e RDNS_PRODUCTION_ANCHOR_QNAME="$QNAME" \
  --entrypoint cargo "$TEST_IMAGE" test --locked --all-features --bin rdns \
  resolver::recursive::tests::qname_minimization_validates_live_com_denial_with_packaged_root_anchor \
  -- --ignored --exact --nocapture --test-threads=1

root_logs="$(docker logs "$ROOT_CONTAINER" 2>&1)"
com_logs="$(docker logs "$COM_CONTAINER" 2>&1)"
for pattern in 'query: com IN A' 'query: com IN DS'; do
  grep -Fq "$pattern" <<<"$root_logs" || { echo "root did not observe minimized query: $pattern" >&2; exit 1; }
  echo "PASS root observed $pattern"
done
grep -Fq "query: $QNAME_LOG IN A" <<<"$com_logs" || { echo ".com did not observe final minimized QNAME" >&2; printf '%s\n' "$com_logs" >&2; exit 1; }
echo "PASS .com observed final query $QNAME_LOG IN A"
if grep -Fq "query: $QNAME_LOG IN A" <<<"$root_logs"; then
  echo "root received the full QNAME; QNAME minimization failed" >&2
  exit 1
fi
echo "PASS packaged production root anchor authenticated root and .com DNSKEYs; NSEC3 Opt-Out denial stayed non-AD; resolver test had no external DNS access"
