#!/usr/bin/env bash
set -Eeuo pipefail

# Verify that the production RFC 5011 root-DNSKEY refresh path authenticates a
# BIND-signed rollover RRset across Ed25519, ECDSA P-256 and P-384. BIND is
# the only authority and all DNS traffic uses a loopback-published port.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
NAME="rdns-rfc5011-bind-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc5011-bind.XXXXXX")"
chmod 0755 "$WORK_DIR"
PORT="$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    find "$WORK_DIR" -type f -name '*.private' -delete
    docker logs "$NAME" 2>/dev/null || true
    echo "rfc5011_interop_artifacts=$WORK_DIR" >&2
  else
    rm -rf "$WORK_DIR" 2>/dev/null || true
  fi
  docker rm -f "$NAME" >/dev/null 2>&1 || true
  exit "$exit_code"
}
trap cleanup EXIT

source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "RFC 5011 BIND interop requires a clean source tree" >&2
  exit 1
fi

if ! docker image inspect "$BIND_IMAGE" >/dev/null 2>&1; then
  echo "Pinned BIND image is not available locally: $BIND_IMAGE" >&2
  exit 1
fi

mkdir -p "$WORK_DIR/keys"
cat >"$WORK_DIR/db.root" <<'ZONE'
$ORIGIN .
$TTL 300
@ IN SOA a.root. hostmaster.root. 2026102901 3600 900 604800 300
@ IN NS a.root.
a.root. IN A 192.0.2.53
ZONE

docker run --platform linux/amd64 --rm \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    for algorithm in ED25519 ECDSAP256SHA256 ECDSAP384SHA384; do
      dnssec-keygen -q -a "$algorithm" -n ZONE -f KSK -K /work/keys . >/dev/null
      dnssec-keygen -q -a "$algorithm" -n ZONE -K /work/keys . >/dev/null
    done
    dnssec-signzone -S -K /work/keys -o . -f /work/db.root.signed /work/db.root
    dnssec-verify -o . /work/db.root.signed
  ' >"$WORK_DIR/signing.log" 2>&1

python3 - "$WORK_DIR" <<'PY'
import base64
from pathlib import Path
import sys

root = Path(sys.argv[1])
found = {}
expected = {13, 14, 15}
for path in (root / "keys").glob("K*.key"):
    fields = path.read_text().split()
    try:
        at = fields.index("DNSKEY")
    except ValueError:
        continue
    flags, protocol, algorithm = map(int, fields[at + 1 : at + 4])
    if flags == 257 and algorithm in expected:
        public_key = base64.b64decode("".join(fields[at + 4 :]))
        rdata = flags.to_bytes(2, "big") + bytes([protocol, algorithm]) + public_key
        if algorithm in found:
            raise SystemExit(f"multiple SEP DNSKEYs generated for algorithm {algorithm}")
        found[algorithm] = rdata.hex()
if set(found) != expected:
    raise SystemExit(f"expected one SEP DNSKEY for algorithms {sorted(expected)}; found {sorted(found)}")
(root / "dnskey-rdata.env").write_text("".join(
    f"RDNS_RFC5011_KEY_{algorithm}={found[algorithm]}\n" for algorithm in sorted(found)
))
PY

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
zone "." { type master; file "/work/db.root.signed"; };
CONF

docker run --platform linux/amd64 -d --rm --name "$NAME" \
  -p "127.0.0.1:${PORT}:53/udp" -p "127.0.0.1:${PORT}:53/tcp" \
  -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/named.conf >/dev/null

ready=0
for _ in $(seq 1 30); do
  if docker exec "$NAME" /usr/bin/dig @127.0.0.1 . DNSKEY +dnssec +norecurse +time=1 +tries=1 \
      >"$WORK_DIR/dnskey-query.txt" 2>&1 \
      && grep -q 'DNSKEY.* 3 14 ' "$WORK_DIR/dnskey-query.txt" \
      && grep -q 'DNSKEY.* 3 15 ' "$WORK_DIR/dnskey-query.txt" \
      && grep -q 'DNSKEY.* 3 13 ' "$WORK_DIR/dnskey-query.txt" \
      && grep -q 'RRSIG.*DNSKEY 14 ' "$WORK_DIR/dnskey-query.txt" \
      && grep -q 'RRSIG.*DNSKEY 15 ' "$WORK_DIR/dnskey-query.txt" \
      && grep -q 'RRSIG.*DNSKEY 13 ' "$WORK_DIR/dnskey-query.txt"; then
    ready=1
    break
  fi
  sleep 1
done
if (( ready == 0 )); then
  echo "BIND did not serve the expected signed mixed-algorithm DNSKEY RRset" >&2
  cat "$WORK_DIR/dnskey-query.txt" >&2 || true
  exit 1
fi

echo "source_commit=$source_commit"
echo "working_tree_dirty=0"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker run --platform linux/amd64 --rm --entrypoint named "$BIND_IMAGE" -V 2>&1 | head -1)"
echo "dnssec_verify=$(tail -1 "$WORK_DIR/signing.log")"
echo "dnskey_rrset_algorithms=13,14,15"

# shellcheck disable=SC1090
source "$WORK_DIR/dnskey-rdata.env"
for pair in 15:13 13:14 14:15; do
  old_algorithm="${pair%%:*}"
  new_algorithm="${pair##*:}"
  old_key_variable="RDNS_RFC5011_KEY_${old_algorithm}"
  new_key_variable="RDNS_RFC5011_KEY_${new_algorithm}"
  echo "profile=anchor_${old_algorithm}_candidate_${new_algorithm}"
  RDNS_RFC5011_BIND_ADDR="127.0.0.1:$PORT" \
  RDNS_RFC5011_OLD_ALGORITHM="$old_algorithm" \
  RDNS_RFC5011_NEW_ALGORITHM="$new_algorithm" \
  RDNS_RFC5011_OLD_KEY_RDATA="${!old_key_variable}" \
  RDNS_RFC5011_NEW_KEY_RDATA="${!new_key_variable}" \
    cargo test --locked --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
      resolver::recursive::tests::bind_signed_root_dnskey_rrset_tracks_mixed_algorithm_candidates \
      -- --ignored --exact --nocapture --test-threads=1
done

echo "PASS: BIND-signed DNSKEY candidate authenticated for Ed25519/P-256/P-384 algorithm pairs over loopback"
