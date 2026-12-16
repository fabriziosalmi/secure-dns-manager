#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise RFC 9156's DNSSEC intermediate cache against an independently
# generated, signed BIND root zone. All traffic remains on loopback.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-qname-dnssec-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-qname-dnssec-bind.XXXXXX")"
chmod 0755 "$WORK_DIR"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then docker logs "$NAME" 2>/dev/null || true; fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT

cat >"$WORK_DIR/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
@ IN SOA a.root. hostmaster.root. 2026102801 3600 900 604800 300
@ IN NS a.root.
a.root. IN A 192.0.2.53
com. IN TXT "signed intermediate NODATA fixture"
example.com. IN A 192.0.2.20
www.example.com. IN A 192.0.2.30
ZONE
docker run --platform linux/amd64 --rm \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    mkdir -p /work/keys /work/nsec /work/nsec3
    ksk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE -f KSK .)"
    zsk="$(cd /work/keys && dnssec-keygen -q -a ED25519 -n ZONE .)"
    cat "/work/keys/${ksk}.key" "/work/keys/${zsk}.key" > /work/dnskeys.txt
    dnssec-signzone -S -K /work/keys -o . -f /work/nsec/db.root.signed /work/db.root
    dnssec-signzone -3 DEADBEEF -S -K /work/keys -o . -f /work/nsec3/db.root.signed /work/db.root
  '

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker run --platform linux/amd64 --rm --entrypoint named "$BIND_IMAGE" -V 2>&1 | head -1)"

for mode in nsec nsec3; do
  if [[ "$mode" == nsec ]]; then
    denial_type=NSEC
  else
    denial_type=NSEC3
  fi
  cat >"$WORK_DIR/named.conf" <<CONF
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  querylog yes;
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "." { type master; file "/work/$mode/db.root.signed"; };
CONF

  docker run --platform linux/amd64 -d --rm --name "$NAME" \
    -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

  ready=0
  for _ in $(seq 1 30); do
    if dig @127.0.0.1 -p "$PORT" . SOA +dnssec +norecurse +time=1 +tries=1 2>&1 | grep -q 'status: NOERROR'; then
      ready=1
      break
    fi
    sleep 1
  done
  if (( ready == 0 )); then
    echo "signed BIND $mode root authority did not become ready" >&2
    exit 1
  fi

  echo "Running signed $denial_type intermediate fixture"
  RDNS_QNAME_DNSSEC_SERVER="127.0.0.1:$PORT" \
  RDNS_QNAME_DNSSEC_KEYS_FILE="$WORK_DIR/dnskeys.txt" \
  RDNS_QNAME_DNSSEC_DENIAL="$denial_type" \
    cargo test --locked --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
    resolver::recursive::tests::qname_minimization_validates_and_reuses_bind_signed_intermediates \
    -- --ignored --exact --nocapture --test-threads=1

  logs="$(docker logs "$NAME" 2>&1)"
  for name in com example.com; do
    count="$(grep -E "query: ${name} IN A([[:space:]]|$)" <<<"$logs" | wc -l | tr -d ' ')"
    if [[ "$count" != 1 ]]; then
      grep -E "query: (com|example\.com|www\.example\.com) IN A" <<<"$logs" >&2 || true
      echo "expected exactly one upstream query for minimized ${name} A; observed ${count}" >&2
      exit 1
    fi
    echo "PASS BIND received one validated intermediate query for $name A with $denial_type"
  done
  count="$(grep -E 'query: www\.example\.com IN A([[:space:]]|$)' <<<"$logs" | wc -l | tr -d ' ')"
  if [[ "$count" != 2 ]]; then
    grep -E "query: (com|example\.com|www\.example\.com) IN A" <<<"$logs" >&2 || true
    echo "expected two final www.example.com A queries; observed ${count}" >&2
    exit 1
  fi
  echo "PASS $denial_type validated cached intermediates suppressed the second walk's repeat queries"
  echo "PASS BIND served both walks over loopback only; no external DNS queried"
  docker rm -f "$NAME" >/dev/null
done
