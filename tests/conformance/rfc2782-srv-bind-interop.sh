#!/usr/bin/env bash
set -Eeuo pipefail

# Compare RFC 2782 SRV wire output from rDNS with pinned BIND over UDP and TCP.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-rdns-rfc2782-srv-bind-interop:$$}"
NETWORK="rdns-rfc2782-srv-bind-interop-$$"
RDNS_NAME="rdns-rfc2782-srv-bind-server-$$"
BIND_NAME="rdns-rfc2782-srv-bind-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc2782-srv-bind.XXXXXX")"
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

mkdir -p "$WORK_DIR/zones"
cat > "$WORK_DIR/zones/srv.test.zone" <<'ZONE'
$ORIGIN srv.test.
$TTL 60
@ IN SOA ns.srv.test. hostmaster.srv.test. 2026102801 3600 900 604800 60
@ IN NS ns.srv.test.
ns IN A 192.0.2.53
_sip._tcp IN SRV 10 20 5060 sip.target.srv.test.
_unavailable._tcp IN SRV 0 0 0 .
sip.target IN A 192.0.2.25
ZONE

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
zone "srv.test" { type master; file "/work/zones/srv.test.zone"; };
CONFIG

cat > "$WORK_DIR/rdns.toml" <<'CONFIG'
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns-rfc2782-srv-bind.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
[control]
socket = "/tmp/rdns-rfc2782-srv-bind.sock"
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

assert_srv_wire() {
  local server="$1" port="$2" owner="$3" expected_length="$4" expected_hex="$5" transport="$6" expected_additional="$7"
  local answer
  local tcp_args=(+notcp)
  if [[ "$transport" == "tcp" ]]; then tcp_args=(+tcp); fi
  answer="$(docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
    @"$server" -p "$port" "$owner" SRV +unknownformat +nocookie "${tcp_args[@]}" \
    +noall +comments +answer +additional +time=1 +tries=1)"
  ANSWER="$answer" EXPECTED_OWNER="$owner" EXPECTED_LENGTH="$expected_length" \
    EXPECTED_HEX="$expected_hex" EXPECTED_ADDITIONAL="$expected_additional" python3 - <<'PY'
import os
import re

answer = os.environ["ANSWER"]
if "status: NOERROR" not in answer or not re.search(r";; flags: [^\n]*\baa\b", answer):
    raise SystemExit(f"SRV query did not return authoritative NOERROR: {answer!r}")
owner = os.environ["EXPECTED_OWNER"].lower().rstrip(".") + "."
if not any(re.match(r"^" + re.escape(owner) + r"\s", line, re.IGNORECASE) for line in answer.splitlines()):
    raise SystemExit(f"answer owner did not match {owner}: {answer!r}")
match = re.search(r"\s(?:SRV|TYPE33)\s+\\#\s+(\d+)\s+([0-9a-fA-F]+)", answer)
if not match:
    raise SystemExit(f"answer did not contain raw SRV wire data: {answer!r}")
length, wire_hex = int(match.group(1)), match.group(2).lower()
expected_length = int(os.environ["EXPECTED_LENGTH"])
expected_hex = os.environ["EXPECTED_HEX"].lower()
if length != expected_length or wire_hex != expected_hex:
    raise SystemExit(f"SRV wire mismatch: got {length} {wire_hex}, expected {expected_length} {expected_hex}")
additional = os.environ["EXPECTED_ADDITIONAL"]
if additional and additional.lower() not in answer.lower() and "c0000219" not in answer.lower():
    raise SystemExit(f"SRV target address was absent from Additional: {answer!r}")
print(f"PASS {owner} SRV {length} octets {wire_hex}")
PY
}

srv_hex="000a001413c4037369700674617267657403737276047465737400"
unavailable_hex="00000000000000"
for mode in authoritative both; do
  if [[ "$mode" == both ]]; then
    python3 - "$WORK_DIR/rdns.toml" <<'PY'
from pathlib import Path
import sys

config = Path(sys.argv[1])
text = config.read_text()
text = text.replace('mode = "authoritative"', 'mode = "both"', 1)
text += '\n[resolver]\ndnssec = false\nqname_minimization = false\n'
config.write_text(text)
PY
    docker restart "$RDNS_NAME" >/dev/null
    ready=0
    for _ in $(seq 1 30); do
      if [[ "$(docker inspect -f '{{.State.Running}}' "$RDNS_NAME" 2>/dev/null || true)" == true ]]; then
        ready=1
        break
      fi
      sleep 1
    done
    [[ "$ready" == 1 ]] || { echo "rDNS did not restart in both mode" >&2; exit 1; }
    sleep 2
  fi

  echo "checking authoritative answers with server_mode=$mode"
  for server in "$RDNS_NAME" "$BIND_NAME"; do
    port="$([[ "$server" == "$RDNS_NAME" ]] && echo 1053 || echo 53)"
    for transport in udp tcp; do
      assert_srv_wire "$server" "$port" _sip._tcp.srv.test 27 "$srv_hex" "$transport" "192.0.2.25"
      assert_srv_wire "$server" "$port" _unavailable._tcp.srv.test 7 "$unavailable_hex" "$transport" ""
    done
  done
done

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "PASS RFC 2782 SRV master-file parsing and authoritative wire RDATA match pinned BIND"
