#!/usr/bin/env bash
set -Eeuo pipefail

# Compare RFC 1035 WKS mnemonic parsing and authoritative wire RDATA against
# pinned BIND. Both servers and all queries run on an internal Docker network.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-wks-bind-interop:$$}"
NETWORK="rdns-wks-bind-interop-$$"
RDNS_NAME="rdns-wks-bind-interop-server-$$"
BIND_NAME="rdns-wks-bind-interop-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-wks-bind-interop.XXXXXX")"
chmod 755 "$WORK_DIR"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    docker logs "$RDNS_NAME" 2>/dev/null || true
    docker logs "$BIND_NAME" 2>/dev/null || true
  fi
  docker rm -f "$RDNS_NAME" "$BIND_NAME" >/dev/null 2>&1 || true
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
    docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

mkdir -p "$WORK_DIR/zones" "$WORK_DIR/bind-zones"
cat > "$WORK_DIR/zones/wks.test.zone" <<'ZONE'
$ORIGIN wks.test.
$TTL 60
@ IN SOA ns.wks.test. hostmaster.wks.test. 2026102801 3600 900 604800 60
@ IN NS ns.wks.test.
ns IN A 192.0.2.53
web IN WKS 192.0.2.25 TCP SMTP HTTP domain
dns IN WKS 192.0.2.53 UDP domain
ZONE

# BIND receives the same addresses, protocols and ports in numeric syntax.
# This keeps the independent wire oracle from depending on local service-name
# databases or mnemonic parsing behavior.
sed -e 's/192\.0\.2\.25 TCP SMTP HTTP domain/192.0.2.25 6 25 80 53/' \
  -e 's/192\.0\.2\.53 UDP domain/192.0.2.53 17 53/' \
  "$WORK_DIR/zones/wks.test.zone" > "$WORK_DIR/bind-zones/wks.test.zone"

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
zone "wks.test" { type master; file "/work/bind-zones/wks.test.zone"; };
CONFIG

cat > "$WORK_DIR/rdns.toml" <<'CONFIG'
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-wks-bind-interop.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
[control]
socket = "/tmp/rdns-wks-bind-interop.sock"
[logging]
level = "info"
format = "text"
[security]
sandbox = false
CONFIG

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  docker build -t "$RDNS_IMAGE" "$ROOT_DIR"
fi
docker network create --internal "$NETWORK" >/dev/null
docker run --platform linux/amd64 -d --rm --name "$BIND_NAME" --network "$NETWORK" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null
docker run -d --rm --name "$RDNS_NAME" --network "$NETWORK" \
  -v "$WORK_DIR/zones:/etc/rdns/zones:ro" -v "$WORK_DIR/rdns.toml:/run/rdns.toml:ro" \
  "$RDNS_IMAGE" --config /run/rdns.toml >/dev/null

ready=0
for _ in $(seq 1 30); do
  if [[ "$(docker inspect -f '{{.State.Running}}' "$RDNS_NAME" 2>/dev/null || true)" == true \
    && "$(docker inspect -f '{{.State.Running}}' "$BIND_NAME" 2>/dev/null || true)" == true ]]; then
    ready=1
    break
  fi
  sleep 1
done
if [[ "$ready" != 1 ]]; then
  echo "rDNS and BIND containers did not both start" >&2
  exit 1
fi
sleep 5

assert_wks_wire() {
  local server="$1" port="$2" owner="$3" expected_length="$4" expected_hex="$5" transport="$6"
  local answer
  if [[ "$transport" == "tcp" ]]; then
    answer="$(docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
      @"$server" -p "$port" "$owner" WKS +unknownformat +nocookie +tcp \
      +noall +comments +answer +time=1 +tries=1)"
  else
    answer="$(docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
      @"$server" -p "$port" "$owner" WKS +unknownformat +nocookie \
      +noall +comments +answer +time=1 +tries=1)"
  fi
  if [[ "$answer" != *"status: NOERROR"* ]]; then
    echo "Diagnostic SOA query at $server:" >&2
    docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
      @"$server" -p "$port" wks.test SOA +nocookie +noall +comments +answer +time=1 +tries=1 >&2 || true
  fi
  ANSWER="$answer" EXPECTED_OWNER="$owner" EXPECTED_LENGTH="$expected_length" \
    EXPECTED_HEX="$expected_hex" python3 - <<'PY'
import os
import re

answer = os.environ["ANSWER"]
expected_length = int(os.environ["EXPECTED_LENGTH"])
expected_hex = os.environ["EXPECTED_HEX"].lower()
if "status: NOERROR" not in answer:
    raise SystemExit(f"DNS query did not receive NOERROR: {answer!r}")
if not re.search(r";; flags: [^\n]*\baa\b", answer):
    raise SystemExit(f"DNS answer was not marked authoritative: {answer!r}")
match = re.search(r"\s(?:WKS|TYPE11)\s+\\#\s+(\d+)\s+([0-9a-fA-F]+)", answer)
if not match:
    raise SystemExit(f"answer did not contain RFC 3597 WKS wire data: {answer!r}")
expected_owner = os.environ["EXPECTED_OWNER"].lower().rstrip(".") + "."
if not any(
    re.match(r"^" + re.escape(expected_owner) + r"\s", line, re.IGNORECASE)
    for line in answer.splitlines()
):
    raise SystemExit(f"answer owner did not match {expected_owner}: {answer!r}")
length, wire_hex = int(match.group(1)), match.group(2).lower()
if length != expected_length or wire_hex != expected_hex:
    raise SystemExit(
        f"WKS wire mismatch: got length={length} hex={wire_hex}, "
        f"expected length={expected_length} hex={expected_hex}"
    )
print(f"PASS {expected_owner} WKS {length} octets {wire_hex}")
PY
}

web_hex="c0000219060000004000000400000080"
dns_hex="c00002351100000000000004"
for server in "$RDNS_NAME" "$BIND_NAME"; do
  port="$([[ "$server" == "$RDNS_NAME" ]] && echo 1053 || echo 53)"
  for transport in udp tcp; do
    assert_wks_wire "$server" "$port" web.wks.test 16 "$web_hex" "$transport"
    assert_wks_wire "$server" "$port" dns.wks.test 12 "$dns_hex" "$transport"
  done
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "PASS RFC 1035 WKS mnemonic parsing and authoritative wire RDATA match pinned BIND"
