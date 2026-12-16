#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise recursive SVCB/HTTPS processing against an independent BIND authority.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-svcb-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-svcb-bind.XXXXXX")"
chmod 755 "$WORK_DIR"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then docker logs "$NAME" 2>/dev/null || true; fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cat >"$WORK_DIR/db.test" <<'ZONE'
$ORIGIN test.
$TTL 60
@ IN SOA ns.test. hostmaster.test. 2026102801 3600 900 604800 60
@ IN NS ns.test.
ns IN A 192.0.2.53
origin IN HTTPS 0 service.test.
service IN HTTPS 1 . alpn=h2
service IN A 192.0.2.80
service IN AAAA 2001:db8::80
alias-only IN HTTPS 0 address-only.test.
address-only IN A 192.0.2.81
address-only IN AAAA 2001:db8::81
ZONE
cat >"$WORK_DIR/named.conf" <<'CONF'
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "test." { type master; file "/work/db.test"; };
CONF

docker run --platform linux/amd64 -d --rm --name "$NAME" \
  -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

ready=0
for _ in $(seq 1 30); do
  if dig @127.0.0.1 -p "$PORT" origin.test HTTPS +time=1 +tries=1 2>&1 | grep -q 'status: NOERROR'; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready == 0 )); then echo "BIND HTTPS authority did not become ready" >&2; exit 1; fi

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker exec "$NAME" named -V 2>&1 | head -1)"
RDNS_SVCB_BIND_AUTHORITY="127.0.0.1:$PORT" cargo test \
  --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
  resolver::recursive::tests::rfc9460_bind_authority_interop_follows_aliases_and_adds_targets \
  -- --ignored --exact --nocapture --test-threads=1
