#!/usr/bin/env bash
set -Eeuo pipefail

# Replays currently authenticated public root/.cz/nic.cz DNSSEC material
# through isolated BIND authorities, then exercises RFC 9156 and a Secure
# NSEC3 NODATA proof with rDNS's packaged production root anchors. Public DNS
# is used only to capture the signed fixture; the resolver test is isolated.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
: "${RDNS_DNSSEC_FORWARDER:?Set RDNS_DNSSEC_FORWARDER to a reachable validating resolver, e.g. 100.100.100.100:53}"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-qname-prod-anchor-$$"
NETWORK="$RUN_ID-net"
TEST_IMAGE="$RUN_ID-test:local"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-prod-anchor.XXXXXX")"
ROOT_CONTAINER="$RUN_ID-root"
CZ_CONTAINER="$RUN_ID-cz"
NIC_CONTAINER="$RUN_ID-nic-cz"
UNBOUND_CONTAINER="$RUN_ID-unbound"
TEST_CONTAINER="$RUN_ID-test"
QNAME="www.nic.cz."
QNAME_LOG="${QNAME%.}"
NXDOMAIN_QNAME="rdns-no-such-$(openssl rand -hex 8).nic.cz."
NXDOMAIN_QNAME_LOG="${NXDOMAIN_QNAME%.}"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$ROOT_CONTAINER" 2>/dev/null || true
    docker logs "$CZ_CONTAINER" 2>/dev/null || true
    docker logs "$NIC_CONTAINER" 2>/dev/null || true
    docker logs "$UNBOUND_CONTAINER" 2>/dev/null || true
    docker logs "$TEST_CONTAINER" 2>/dev/null || true
  fi
  docker rm -f "$ROOT_CONTAINER" "$CZ_CONTAINER" "$NIC_CONTAINER" "$UNBOUND_CONTAINER" "$TEST_CONTAINER" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  docker image rm "$TEST_IMAGE" >/dev/null 2>&1 || true
  if (( exit_code != 0 )) && [[ -n "${RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR:-}" ]]; then
    if [[ -e "$RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR" ]]; then
      echo "Refusing to overwrite production-anchor artifact directory: $RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR" >&2
    else
      mkdir -p "$(dirname "$RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR")"
      cp -R "$WORK_DIR" "$RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR"
      echo "production_anchor_failure_artifacts=$RDNS_PRODUCTION_ANCHOR_ARTIFACT_DIR" >&2
    fi
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

command -v dig >/dev/null || { echo "dig is required" >&2; exit 2; }
mkdir -p "$WORK_DIR/root" "$WORK_DIR/cz" "$WORK_DIR/nic-cz"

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
capture_answer cz. DS "$WORK_DIR/root/cz-ds.zone" NOERROR
capture_answer cz. SOA "$WORK_DIR/cz/soa.zone" NOERROR
capture_answer cz. NS "$WORK_DIR/cz/ns.zone" NOERROR
capture_answer cz. DNSKEY "$WORK_DIR/cz/dnskey.zone" NOERROR
capture_answer cz. NSEC3PARAM "$WORK_DIR/cz/nsec3param.zone" NOERROR
capture_answer nic.cz. DS "$WORK_DIR/cz/nic-cz-ds.zone" NOERROR
capture_answer nic.cz. SOA "$WORK_DIR/nic-cz/soa.zone" NOERROR
capture_answer nic.cz. NS "$WORK_DIR/nic-cz/ns.zone" NOERROR
capture_answer nic.cz. DNSKEY "$WORK_DIR/nic-cz/dnskey.zone" NOERROR
capture_answer nic.cz. NSEC3PARAM "$WORK_DIR/nic-cz/nsec3param.zone" NOERROR
capture_answer a.ns.nic.cz. A "$WORK_DIR/nic-cz/a-ns-a.zone" NOERROR
capture_answer b.ns.nic.cz. A "$WORK_DIR/nic-cz/b-ns-a.zone" NOERROR
capture_answer d.ns.nic.cz. A "$WORK_DIR/nic-cz/d-ns-a.zone" NOERROR
capture_answer "$QNAME" A "$WORK_DIR/nic-cz/www-a.zone" NOERROR
capture_answer "$QNAME" AAAA "$WORK_DIR/nic-cz/www-aaaa.zone" NOERROR
capture_authority "$QNAME" MX "$WORK_DIR/nic-cz/nodata.zone" NOERROR
capture_authority "$NXDOMAIN_QNAME" MX "$WORK_DIR/nic-cz/nxdomain.zone" NXDOMAIN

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
grep -Eq '[[:space:]]DS[[:space:]]+20237[[:space:]]+13[[:space:]]+2[[:space:]]' "$WORK_DIR/root/cz-ds.zone" \
  || { echo "captured .cz DS is not the current SHA-256 delegation digest" >&2; exit 1; }
grep -Eq '[[:space:]]RRSIG[[:space:]]+DS[[:space:]]+8[[:space:]]+1[[:space:]]' "$WORK_DIR/root/cz-ds.zone" \
  || { echo "captured .cz DS lacks its root signature" >&2; exit 1; }
for zone_dir in "$WORK_DIR/cz" "$WORK_DIR/nic-cz"; do
  grep -Eq '[[:space:]]DNSKEY[[:space:]]+257[[:space:]]+3[[:space:]]+13[[:space:]]' "$zone_dir/dnskey.zone" \
    || { echo "captured DNSKEY lacks its ECDSA KSK: $zone_dir" >&2; exit 1; }
  grep -Eq '[[:space:]]RRSIG[[:space:]]+DNSKEY[[:space:]]' "$zone_dir/dnskey.zone" \
    || { echo "captured DNSKEY set lacks its signature: $zone_dir" >&2; exit 1; }
  grep -Eq '[[:space:]]RRSIG[[:space:]]+SOA[[:space:]]' "$zone_dir/soa.zone" \
    || { echo "captured SOA lacks its signature: $zone_dir" >&2; exit 1; }
done
grep -Eq '[[:space:]]RRSIG[[:space:]]+DS[[:space:]]+13[[:space:]]+2[[:space:]]' "$WORK_DIR/cz/nic-cz-ds.zone" \
  || { echo "captured nic.cz DS lacks its .cz signature" >&2; exit 1; }
grep -Eq '[[:space:]]NSEC3PARAM[[:space:]]+1[[:space:]]+0[[:space:]]+0[[:space:]]+-' "$WORK_DIR/nic-cz/nsec3param.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3PARAM[[:space:]]' "$WORK_DIR/nic-cz/nsec3param.zone" \
  || { echo "captured nic.cz NSEC3 parameters lack their signature" >&2; exit 1; }
grep -Eq '[[:space:]]SOA[[:space:]]' "$WORK_DIR/nic-cz/nodata.zone" \
  && grep -Eq '[[:space:]]NSEC3[[:space:]]+1[[:space:]]+0[[:space:]]' "$WORK_DIR/nic-cz/nodata.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]' "$WORK_DIR/nic-cz/nodata.zone" \
  || { echo "captured nic.cz NODATA lacks signed non-Opt-Out NSEC3 material" >&2; exit 1; }
grep -Eq '[[:space:]]SOA[[:space:]]' "$WORK_DIR/nic-cz/nxdomain.zone" \
  && grep -Eq '[[:space:]]NSEC3[[:space:]]+1[[:space:]]+0[[:space:]]' "$WORK_DIR/nic-cz/nxdomain.zone" \
  && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]' "$WORK_DIR/nic-cz/nxdomain.zone" \
  || { echo "captured nic.cz NXDOMAIN lacks signed non-Opt-Out NSEC3 material" >&2; exit 1; }

awk '$4 == "DS" { digest = ""; for (i = 8; i <= NF; i++) digest = digest $i; if (length(digest) != 64) exit 2; print $1, $2, $3, $4, $5, $6, $7, digest; found = 1 } END { if (!found) exit 1 }' \
  "$WORK_DIR/cz/nic-cz-ds.zone" >"$WORK_DIR/nic-cz/unbound-trust-anchor.ds"
UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match the pinned validator image" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi

cat >"$WORK_DIR/root/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
cz. IN NS a.ns.nic.cz.
a.ns.nic.cz. IN A 198.18.0.54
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
  "$WORK_DIR/root/cz-ds.zone" >>"$WORK_DIR/root/db.root"

cat >"$WORK_DIR/cz/db.cz" <<'ZONE'
$ORIGIN cz.
$TTL 300
nic IN NS a.ns.nic.cz.
a.ns.nic.cz. IN A 198.18.0.55
ZONE
cat "$WORK_DIR/cz/soa.zone" "$WORK_DIR/cz/ns.zone" "$WORK_DIR/cz/dnskey.zone" \
  "$WORK_DIR/cz/nsec3param.zone" "$WORK_DIR/cz/nic-cz-ds.zone" >>"$WORK_DIR/cz/db.cz"

cat >"$WORK_DIR/nic-cz/db.nic-cz" <<'ZONE'
$ORIGIN nic.cz.
$TTL 300
ZONE
cat "$WORK_DIR/nic-cz/soa.zone" "$WORK_DIR/nic-cz/ns.zone" \
  "$WORK_DIR/nic-cz/dnskey.zone" "$WORK_DIR/nic-cz/nsec3param.zone" \
  "$WORK_DIR/nic-cz/a-ns-a.zone" "$WORK_DIR/nic-cz/b-ns-a.zone" \
  "$WORK_DIR/nic-cz/d-ns-a.zone" \
  "$WORK_DIR/nic-cz/www-a.zone" "$WORK_DIR/nic-cz/www-aaaa.zone" \
  "$WORK_DIR/nic-cz/nodata.zone" "$WORK_DIR/nic-cz/nxdomain.zone" >>"$WORK_DIR/nic-cz/db.nic-cz"

cat >"$WORK_DIR/root/named.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type master; file "/work/db.root"; };
CONF
cat >"$WORK_DIR/cz/named.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "cz." { type master; file "/work/db.cz"; };
CONF
cat >"$WORK_DIR/nic-cz/named.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; };
  recursion no; allow-query { any; }; querylog yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "nic.cz." { type master; file "/work/db.nic-cz"; };
CONF
cat >"$WORK_DIR/nic-cz/unbound.conf" <<'CONF'
server:
  interface: 0.0.0.0
  port: 53
  do-ip4: yes
  do-ip6: no
  username: ""
  chroot: ""
  use-syslog: no
  access-control: 198.18.0.0/24 allow
  val-permissive-mode: no
  val-log-level: 2
  trust-anchor-file: /work/unbound-trust-anchor.ds
  qname-minimisation: yes
  hide-identity: yes
  hide-version: yes
forward-zone:
  name: "nic.cz."
  forward-addr: 198.18.0.55@53
  forward-first: no
CONF

docker run --platform linux/amd64 --rm -v "$WORK_DIR:/work" -w /work \
  --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    named-checkzone . /work/root/db.root
    named-checkzone cz. /work/cz/db.cz
    named-checkzone nic.cz. /work/nic-cz/db.nic-cz
  '
docker network create --internal --subnet 198.18.0.0/24 "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$ROOT_CONTAINER" --network "$NETWORK" --ip 198.18.0.53 \
  -v "$WORK_DIR/root:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$CZ_CONTAINER" --network "$NETWORK" --ip 198.18.0.54 \
  -v "$WORK_DIR/cz:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run --platform linux/amd64 -d --rm --name "$NIC_CONTAINER" --network "$NETWORK" --ip 198.18.0.55 \
  -v "$WORK_DIR/nic-cz:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
UNBOUND_PLATFORM="$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$UNBOUND_IMAGE")"
docker run --platform "$UNBOUND_PLATFORM" -d --rm --name "$UNBOUND_CONTAINER" --network "$NETWORK" --ip 198.18.0.56 \
  -v "$WORK_DIR/nic-cz:/work:ro" --entrypoint unbound "$UNBOUND_IMAGE" \
  -d -c /work/unbound.conf >/dev/null

for probe in \
  '198.18.0.53|.|DNSKEY' \
  '198.18.0.53|cz.|NS' \
  '198.18.0.53|cz.|DS' \
  '198.18.0.54|cz.|DNSKEY' \
  '198.18.0.54|nic.cz.|DS' \
  '198.18.0.55|nic.cz.|DNSKEY' \
  "198.18.0.55|$QNAME|MX"; do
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
    docker logs "$CZ_CONTAINER" 2>&1 || true
    docker logs "$NIC_CONTAINER" 2>&1 || true
    exit 1
  fi
  echo "PASS BIND authority responds at $server to $name $type"
  if [[ "$type" == MX && "$server" == 198.18.0.55 ]]; then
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
echo "unbound_image=$UNBOUND_IMAGE@$UNBOUND_IMAGE_DIGEST ($UNBOUND_PLATFORM)"
echo "test_runner_image=$(docker image inspect --format '{{.Id}}' "$TEST_IMAGE")"
echo "root_anchor_key_tag=38696"
echo "query_name=$QNAME"
shasum -a 256 "$WORK_DIR/root/db.root" "$WORK_DIR/cz/db.cz" "$WORK_DIR/nic-cz/db.nic-cz"

docker run --rm --name "$TEST_CONTAINER" --network "$NETWORK" --memory=4g --cpus=4 \
  -e RDNS_PRODUCTION_ANCHOR_SERVER=198.18.0.53:53 \
  -e RDNS_PRODUCTION_ANCHOR_TLD=cz. \
  -e RDNS_PRODUCTION_ANCHOR_CHILD=nic.cz. \
  -e RDNS_PRODUCTION_ANCHOR_QNAME="$QNAME" \
  -e RDNS_PRODUCTION_ANCHOR_EXPECT_NXDOMAIN=0 \
  --entrypoint cargo "$TEST_IMAGE" test --locked --all-features --bin rdns \
  resolver::recursive::tests::qname_minimization_validates_secure_nsec3_negative_with_packaged_root_anchor \
  -- --ignored --exact --nocapture --test-threads=1

for probe in "$QNAME_LOG|NOERROR" "$NXDOMAIN_QNAME_LOG|NXDOMAIN"; do
  name="${probe%%|*}"
  expected_status="${probe#*|}"
  answer=""
  ready=0
  for _ in $(seq 1 30); do
    answer="$(docker run --rm --network "$NETWORK" --platform linux/amd64 \
      --entrypoint dig "$BIND_IMAGE" @198.18.0.56 "$name" MX +dnssec +time=1 +tries=1 \
      +noall +comments +answer +authority 2>&1 || true)"
    if grep -Eq "status: $expected_status," <<<"$answer" \
      && grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$answer" \
      && grep -Eq '[[:space:]]SOA[[:space:]]' <<<"$answer" \
      && grep -Eq '[[:space:]]NSEC3[[:space:]]+1[[:space:]]+0[[:space:]]' <<<"$answer" \
      && grep -Eq '[[:space:]]RRSIG[[:space:]]+NSEC3[[:space:]]+13[[:space:]]' <<<"$answer"; then
      ready=1
      break
    fi
    sleep 0.2
  done
  if (( ready == 0 )); then
    printf '%s\n' "$answer" >&2
    docker logs "$UNBOUND_CONTAINER" >&2 || true
    echo "Unbound did not independently validate $expected_status $name MX" >&2
    exit 1
  fi
  echo "PASS Unbound 1.26.2 independently validates $expected_status $name MX with signed NSEC3 and AD"
done

docker run --rm --name "$TEST_CONTAINER" --network "$NETWORK" --memory=4g --cpus=4 \
  -e RDNS_PRODUCTION_ANCHOR_SERVER=198.18.0.53:53 \
  -e RDNS_PRODUCTION_ANCHOR_TLD=cz. \
  -e RDNS_PRODUCTION_ANCHOR_CHILD=nic.cz. \
  -e RDNS_PRODUCTION_ANCHOR_QNAME="$NXDOMAIN_QNAME" \
  -e RDNS_PRODUCTION_ANCHOR_EXPECT_NXDOMAIN=1 \
  --entrypoint cargo "$TEST_IMAGE" test --locked --all-features --bin rdns \
  resolver::recursive::tests::qname_minimization_validates_secure_nsec3_negative_with_packaged_root_anchor \
  -- --ignored --exact --nocapture --test-threads=1

root_logs="$(docker logs "$ROOT_CONTAINER" 2>&1)"
cz_logs="$(docker logs "$CZ_CONTAINER" 2>&1)"
nic_logs="$(docker logs "$NIC_CONTAINER" 2>&1)"
for pattern in 'query: cz IN A' 'query: cz IN DS'; do
  grep -Fq "$pattern" <<<"$root_logs" || { echo "root did not observe minimized query: $pattern" >&2; exit 1; }
  echo "PASS root observed $pattern"
done
for pattern in 'query: nic.cz IN A' 'query: nic.cz IN DS'; do
  grep -Fq "$pattern" <<<"$cz_logs" || { echo ".cz did not observe minimized query: $pattern" >&2; exit 1; }
  echo "PASS .cz observed $pattern"
done
grep -Fq "query: $QNAME_LOG IN MX" <<<"$nic_logs" || { echo "nic.cz did not observe final minimized QNAME" >&2; printf '%s\n' "$nic_logs" >&2; exit 1; }
echo "PASS nic.cz observed final query $QNAME_LOG IN MX"
grep -Fq "query: $NXDOMAIN_QNAME_LOG IN MX" <<<"$nic_logs" || { echo "nic.cz did not observe final NXDOMAIN QNAME" >&2; printf '%s\n' "$nic_logs" >&2; exit 1; }
echo "PASS nic.cz observed final query $NXDOMAIN_QNAME_LOG IN MX"
if grep -Fq "$QNAME_LOG IN MX" <<<"$root_logs$cz_logs" || grep -Fq "$NXDOMAIN_QNAME_LOG IN MX" <<<"$root_logs$cz_logs"; then
  echo "an ancestor received the full QNAME; QNAME minimization failed" >&2
  exit 1
fi
echo "PASS packaged production root anchor authenticated root/.cz/nic.cz; non-Opt-Out NSEC3 NODATA and NXDOMAIN validated Secure with AD; resolver tests had no external DNS access"
echo "PASS Unbound independently validated both child denial proofs using a pinned nic.cz DS anchor and an internal-only BIND forwarder"
