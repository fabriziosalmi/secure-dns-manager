#!/usr/bin/env bash
set -Eeuo pipefail

# Live, opt-in DNSSEC test for forwarding deployments. The upstream supplies
# untrusted DNSSEC material; rDNS must authenticate it using its own root
# trust anchors. No upstream AD bit is accepted as proof.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
: "${RDNS_DNSSEC_FORWARDER:?Set RDNS_DNSSEC_FORWARDER to a reachable recursive DNS endpoint, e.g. 192.0.2.53:53}"
VALID_ZONES_CSV="${RDNS_DNSSEC_VALID_ZONES:-${RDNS_DNSSEC_VALID_ZONE:-cloudflare.com}}"
BOGUS_ZONE="${RDNS_DNSSEC_BOGUS_ZONE:-dnssec-failed.org}"
command -v dig >/dev/null || { echo "dig is required" >&2; exit 2; }
IFS=, read -r -a VALID_ZONES <<< "$VALID_ZONES_CSV"
if ((${#VALID_ZONES[@]} == 0)) || [[ -z "${VALID_ZONES[0]}" ]]; then
  echo "At least one RDNS_DNSSEC_VALID_ZONES entry is required" >&2
  exit 2
fi

cargo build --locked --manifest-path "$ROOT_DIR/Cargo.toml" --bin rdns
BIN="$ROOT_DIR/target/debug/rdns"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-dnssec-forwarded.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
)"
PID=""

cleanup() {
  local exit_code=$?
  trap - EXIT
  if [[ -n "$PID" ]]; then
    kill "$PID" 2>/dev/null || true
    wait "$PID" 2>/dev/null || true
  fi
  if (( exit_code != 0 )); then
    cat "$WORK_DIR/rdns.log" >&2 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

cat > "$WORK_DIR/rdns.toml" <<CONFIG
[server]
mode = "resolver"
user = "rdns"
group = "rdns"
pidfile = "$WORK_DIR/rdns.pid"
[listeners]
udp = ["127.0.0.1:$PORT"]
tcp = ["127.0.0.1:$PORT"]
[resolver]
forwarders = ["$RDNS_DNSSEC_FORWARDER"]
dnssec = true
[control]
socket = "$WORK_DIR/control.sock"
[security]
allow_recursion = ["127.0.0.0/8"]
sandbox = false
[logging]
level = "debug"
format = "text"
CONFIG

RUST_LOG=debug "$BIN" --config "$WORK_DIR/rdns.toml" >"$WORK_DIR/rdns.log" 2>&1 &
PID=$!

ready=0
for _ in $(seq 1 50); do
  if dig +time=1 +tries=1 @127.0.0.1 -p "$PORT" "${VALID_ZONES[0]}" A +short >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 0.2
done
if [[ "$ready" != 1 ]]; then
  echo "rDNS did not become ready" >&2
  exit 1
fi

query() {
  dig +time=10 +tries=1 @127.0.0.1 -p "$PORT" "$1" "$2" +dnssec +noall +comments +answer +authority
}

for zone in "${VALID_ZONES[@]}"; do
  [[ -n "$zone" ]] || { echo "Empty zone in RDNS_DNSSEC_VALID_ZONES" >&2; exit 2; }
  for attempt in 1 2 3; do
    answer="$(query "$zone" A)"
    if ! grep -Eq 'status: NOERROR' <<<"$answer" \
      || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$answer" \
      || ! grep -Eq 'RRSIG[[:space:]]+A' <<<"$answer"; then
      echo "valid signed A answer for $zone failed DNSSEC validation on attempt $attempt" >&2
      printf '%s\n' "$answer" >&2
      exit 1
    fi
  done

  dnskey="$(query "$zone" DNSKEY)"
  if ! grep -Eq 'status: NOERROR' <<<"$dnskey" \
    || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$dnskey" \
    || ! grep -Eq 'RRSIG[[:space:]]+DNSKEY' <<<"$dnskey"; then
    echo "valid signed DNSKEY answer for $zone failed DNSSEC validation" >&2
    printf '%s\n' "$dnskey" >&2
    exit 1
  fi
done

# Exercise the packaged production root trust anchors against the live root
# DNSKEY RRset. The key-tag assertion pins this probe to the active KSK-2024
# rollover instead of allowing a stale response to pass as a generic DNSKEY.
root_dnskey="$(query . DNSKEY)"
if ! grep -Eq 'status: NOERROR' <<<"$root_dnskey" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$root_dnskey" \
  || ! grep -Eq '[[:space:]]RRSIG[[:space:]]+DNSKEY[[:space:]]' <<<"$root_dnskey"; then
  echo "root DNSKEY RRset was not authenticated using the packaged root trust anchors" >&2
  printf '%s\n' "$root_dnskey" >&2
  exit 1
fi
root_ksk_tags="$(printf '%s\n' "$root_dnskey" | python3 -c '
import base64
import struct
import sys

tags = set()
for line in sys.stdin:
    fields = line.split()
    if "DNSKEY" not in fields:
        continue
    index = fields.index("DNSKEY")
    try:
        flags, protocol, algorithm = map(int, fields[index + 1:index + 4])
        public_key = base64.b64decode("".join(fields[index + 4:]), validate=True)
    except (ValueError, base64.binascii.Error):
        continue
    rdata = struct.pack("!HBB", flags, protocol, algorithm) + public_key
    accumulator = sum(octet << (8 if offset % 2 == 0 else 0)
                      for offset, octet in enumerate(rdata))
    accumulator += (accumulator >> 16) & 0xFFFF
    tag = accumulator & 0xFFFF
    if flags == 257 and protocol == 3 and algorithm == 8:
        tags.add(tag)
print(" ".join(str(tag) for tag in sorted(tags)))
')"
if ! grep -Eq '(^|[[:space:]])38696($|[[:space:]])' <<<"$root_ksk_tags"; then
  echo "authenticated root DNSKEY RRset does not contain active KSK-2024 (38696)" >&2
  printf '%s\n' "$root_dnskey" >&2
  exit 1
fi
echo "PASS authenticated root DNSKEY RRset contains active KSK-2024 key tag 38696"

bogus="$(query "$BOGUS_ZONE" A)"
if ! grep -Eq 'status: SERVFAIL' <<<"$bogus"; then
  echo "Bogus signed answer was not rejected" >&2
  printf '%s\n' "$bogus" >&2
  exit 1
fi

# RFC 4035 §3.2.2: CD=1 lets the client receive data the validating
# resolver would otherwise reject. DO controls whether DNSSEC records are
# returned; neither variant may claim AD for data that was not validated.
bogus_cd_do="$(dig +time=10 +tries=1 @127.0.0.1 -p "$PORT" "$BOGUS_ZONE" A \
  +cdflag +dnssec +noall +comments +answer +authority)"
if ! grep -Eq 'status: NOERROR' <<<"$bogus_cd_do" \
  || ! grep -Eq 'flags:.*[[:space:]]cd([[:space:];]|$)' <<<"$bogus_cd_do" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$bogus_cd_do" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$bogus_cd_do" \
  || ! grep -Eq 'RRSIG[[:space:]]+A' <<<"$bogus_cd_do"; then
  echo "CD=1, DO=1 did not return the unchecked signed answer without AD" >&2
  printf '%s\n' "$bogus_cd_do" >&2
  exit 1
fi

bogus_cd_no_do="$(dig +time=10 +tries=1 @127.0.0.1 -p "$PORT" "$BOGUS_ZONE" A \
  +cdflag +noedns +noall +comments +answer +authority +additional)"
if ! grep -Eq 'status: NOERROR' <<<"$bogus_cd_no_do" \
  || ! grep -Eq 'flags:.*[[:space:]]cd([[:space:];]|$)' <<<"$bogus_cd_no_do" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$bogus_cd_no_do" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$bogus_cd_no_do" \
  || grep -Eq 'RRSIG[[:space:]]' <<<"$bogus_cd_no_do" \
  || ! grep -Eq 'ADDITIONAL: 0' <<<"$bogus_cd_no_do"; then
  echo "CD=1, DO=0 did not return unchecked A data without DNSSEC records or OPT" >&2
  printf '%s\n' "$bogus_cd_no_do" >&2
  exit 1
fi

# The CD=1 response above is deliberately cacheable for unchecked clients.
# A later validating client must revalidate that cached RRset and still get
# SERVFAIL; otherwise CD would let one client poison answers for all clients.
bogus_after_cd="$(query "$BOGUS_ZONE" A)"
if ! grep -Eq 'status: SERVFAIL' <<<"$bogus_after_cd" \
  || grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$bogus_after_cd"; then
  echo "Bogus data admitted with CD=1 escaped cache validation to a validating client" >&2
  printf '%s\n' "$bogus_after_cd" >&2
  exit 1
fi
if ! grep -F 'Cached DNSSEC response validation result' "$WORK_DIR/rdns.log" \
    | grep -F "$BOGUS_ZONE" \
    | grep -F 'Bogus' >/dev/null; then
  echo "The post-CD SERVFAIL was not proven to come from a cached Bogus RRset" >&2
  exit 1
fi
echo "PASS RFC 4035 cached CD=1 Bogus data is revalidated and rejected for a validating client"

# The cache is shared by UDP and TCP listeners. Exercise both directions so
# an unchecked answer cannot cross the transport boundary to a validating
# client either.
bogus_tcp_cd="$(dig +tcp +time=10 +tries=1 @127.0.0.1 -p "$PORT" "$BOGUS_ZONE" A \
  +cdflag +noedns +noall +comments +answer +authority +additional)"
if ! grep -Eq 'status: NOERROR' <<<"$bogus_tcp_cd" \
  || ! grep -Eq 'flags:.*[[:space:]]cd([[:space:];]|$)' <<<"$bogus_tcp_cd" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$bogus_tcp_cd" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$bogus_tcp_cd" \
  || grep -Eq 'RRSIG[[:space:]]' <<<"$bogus_tcp_cd" \
  || ! grep -Eq 'ADDITIONAL: 0' <<<"$bogus_tcp_cd"; then
  echo "TCP CD=1, DO=0 did not return the unchecked answer without DNSSEC records or OPT" >&2
  printf '%s\n' "$bogus_tcp_cd" >&2
  exit 1
fi

for transport in udp tcp; do
  if [[ "$transport" == tcp ]]; then
    bogus_cross_transport="$(dig +tcp +time=10 +tries=1 \
      @127.0.0.1 -p "$PORT" "$BOGUS_ZONE" A +dnssec +noall +comments +answer +authority)"
  else
    bogus_cross_transport="$(dig +time=10 +tries=1 \
      @127.0.0.1 -p "$PORT" "$BOGUS_ZONE" A +dnssec +noall +comments +answer +authority)"
  fi
  if ! grep -Eq 'status: SERVFAIL' <<<"$bogus_cross_transport" \
    || grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$bogus_cross_transport"; then
    echo "Cached CD=1 Bogus data escaped validation on the $transport listener" >&2
    printf '%s\n' "$bogus_cross_transport" >&2
    exit 1
  fi
done
echo "PASS RFC 4035 CD cache isolation across UDP/TCP: unchecked TCP data remains Bogus to validating clients"

echo "PASS RFC 4035 CD=1 returns Bogus data without AD; DO selects RRSIG visibility and no-EDNS response has no OPT"

# Verify authenticated denial using stable names from independently signed
# zones: ISC provides an NSEC NXDOMAIN proof; IETF's www host has no MX RRset.
nxdomain="$(query doesnotexist.isc.org A)"
if ! grep -Eq 'status: NXDOMAIN' <<<"$nxdomain" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$nxdomain" \
  || ! grep -Eq '[[:space:]]NSEC[[:space:]]' <<<"$nxdomain" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC' <<<"$nxdomain"; then
  echo "signed ISC NXDOMAIN proof was not authenticated" >&2
  printf '%s\n' "$nxdomain" >&2
  exit 1
fi

nodata="$(query www.ietf.org MX)"
if ! grep -Eq 'status: NOERROR' <<<"$nodata" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$nodata" \
  || ! grep -Eq 'ANSWER: 0[,;]' <<<"$nodata" \
  || ! grep -Eq '[[:space:]]SOA[[:space:]]' <<<"$nodata" \
  || ! grep -Eq '[[:space:]]NSEC[[:space:]]' <<<"$nodata" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC' <<<"$nodata"; then
  echo "signed IETF MX NODATA proof was not authenticated" >&2
  printf '%s\n' "$nodata" >&2
  exit 1
fi

# nsec3.uk is an independently operated NSEC3 validation test zone.
nsec3_nxdomain="$(query doesnotexist.nsec3.uk A)"
if ! grep -Eq 'status: NXDOMAIN' <<<"$nsec3_nxdomain" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$nsec3_nxdomain" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]' <<<"$nsec3_nxdomain" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC3' <<<"$nsec3_nxdomain"; then
  echo "signed NSEC3 NXDOMAIN proof was not authenticated" >&2
  printf '%s\n' "$nsec3_nxdomain" >&2
  exit 1
fi

nsec3_nodata="$(query www.nsec3.uk MX)"
if ! grep -Eq 'status: NOERROR' <<<"$nsec3_nodata" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$nsec3_nodata" \
  || ! grep -Eq 'ANSWER: 0[,;]' <<<"$nsec3_nodata" \
  || ! grep -Eq '[[:space:]]SOA[[:space:]]' <<<"$nsec3_nodata" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]' <<<"$nsec3_nodata" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC3' <<<"$nsec3_nodata"; then
  echo "signed NSEC3 MX NODATA proof was not authenticated" >&2
  printf '%s\n' "$nsec3_nodata" >&2
  exit 1
fi

# The test zone's signed CNAME target is deliberately nonexistent.
cname_nxdomain="$(query nxd-rhs-cname.nsec3.uk A)"
if ! grep -Eq 'status: NXDOMAIN' <<<"$cname_nxdomain" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$cname_nxdomain" \
  || ! grep -Eq '[[:space:]]CNAME[[:space:]]' <<<"$cname_nxdomain" \
  || ! grep -Eq 'RRSIG[[:space:]]+CNAME' <<<"$cname_nxdomain" \
  || ! grep -Eq '[[:space:]]SOA[[:space:]]' <<<"$cname_nxdomain" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]' <<<"$cname_nxdomain" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC3' <<<"$cname_nxdomain"; then
  echo "signed CNAME-to-NXDOMAIN response was not authenticated" >&2
  printf '%s\n' "$cname_nxdomain" >&2
  exit 1
fi

# This signed CNAME crosses into a signed zone where MX is absent.
cname_nodata="$(query local-cname.nsec3.uk MX)"
if ! grep -Eq 'status: NOERROR' <<<"$cname_nodata" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$cname_nodata" \
  || ! grep -Eq '[[:space:]]CNAME[[:space:]]' <<<"$cname_nodata" \
  || ! grep -Eq 'RRSIG[[:space:]]+CNAME' <<<"$cname_nodata" \
  || grep -Eq '[[:space:]]IN[[:space:]]+MX[[:space:]]' <<<"$cname_nodata" \
  || ! grep -Eq '[[:space:]]SOA[[:space:]]' <<<"$cname_nodata" \
  || ! grep -Eq '[[:space:]]NSEC[[:space:]]' <<<"$cname_nodata" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC' <<<"$cname_nodata"; then
  echo "signed CNAME-to-NODATA response was not authenticated" >&2
  printf '%s\n' "$cname_nodata" >&2
  exit 1
fi

# The parent proves unsigned.nsec3.uk has no DS; the child SOA must stay
# Insecure and must not acquire AD merely because its parent was authenticated.
unsigned_ds="$(query unsigned.nsec3.uk DS)"
if ! grep -Eq 'status: NOERROR' <<<"$unsigned_ds" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$unsigned_ds" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]' <<<"$unsigned_ds" \
  || grep -Eq '[[:space:]]IN[[:space:]]+DS[[:space:]]' <<<"$unsigned_ds"; then
  echo "authenticated DS absence for unsigned delegation failed" >&2
  printf '%s\n' "$unsigned_ds" >&2
  exit 1
fi

unsigned_soa="$(query unsigned.nsec3.uk SOA)"
if ! grep -Eq 'status: NOERROR' <<<"$unsigned_soa" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$unsigned_soa" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+SOA[[:space:]]' <<<"$unsigned_soa" \
  || grep -Eq 'RRSIG[[:space:]]+SOA' <<<"$unsigned_soa"; then
  echo "unsigned child-zone SOA was not truthfully classified Insecure" >&2
  printf '%s\n' "$unsigned_soa" >&2
  exit 1
fi

# Algorithm 16 (Ed448) must authenticate when its chain and signatures validate.
ed448_answer="$(query alg-16.nsec3.uk SOA)"
if ! grep -Eq 'status: NOERROR' <<<"$ed448_answer" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$ed448_answer" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+SOA[[:space:]]' <<<"$ed448_answer" \
  || ! grep -Eq 'RRSIG[[:space:]]+SOA[[:space:]]+16([[:space:]]|$)' <<<"$ed448_answer"; then
  echo "valid Ed448-signed DNSSEC answer was not authenticated" >&2
  printf '%s\n' "$ed448_answer" >&2
  exit 1
fi

# RFC 5155 section 9.2 forbids AD when the next-closer proof is Opt-Out.
nsec3_optout="$(query doesnotexist.nsec3o-a.nsec3.uk A)"
if ! grep -Eq 'status: NXDOMAIN' <<<"$nsec3_optout" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$nsec3_optout" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]+1[[:space:]]+1([[:space:]]|$)' <<<"$nsec3_optout" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC3' <<<"$nsec3_optout"; then
  echo "NSEC3 Opt-Out next-closer proof violated RFC 5155 AD handling" >&2
  printf '%s\n' "$nsec3_optout" >&2
  exit 1
fi

for algorithm_case in \
  "rsa-2048-sha256 8" \
  "rsa-4096-sha512 10" \
  "ecdsa-p256-sha256 13" \
  "ecdsa-p384-sha384 14" \
  "ed25519 15"; do
  read -r algorithm_name algorithm_number <<<"$algorithm_case"
  algorithm_answer="$(query "test.$algorithm_name.naughty-nameserver.com" A)"
  if ! grep -Eq 'status: NOERROR' <<<"$algorithm_answer" \
    || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$algorithm_answer" \
    || ! grep -Eq "RRSIG[[:space:]]+A[[:space:]]+$algorithm_number([[:space:]]|$)" <<<"$algorithm_answer"; then
    echo "DNSSEC algorithm $algorithm_number failed live signature validation" >&2
    printf '%s\n' "$algorithm_answer" >&2
    exit 1
  fi
done

# RFC 9905 requires RSASHA1 signatures to be treated as unsupported for
# security status while retaining their cryptographic implementation.
sha1_signed_answer="$(query test.rsa-1024-sha1.naughty-nameserver.com A)"
if ! grep -Eq 'status: NOERROR' <<<"$sha1_signed_answer" \
  || grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$sha1_signed_answer" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]' <<<"$sha1_signed_answer" \
  || ! grep -Eq 'RRSIG[[:space:]]+A[[:space:]]+5([[:space:]]|$)' <<<"$sha1_signed_answer"; then
  echo "RFC 9905 RSASHA1-only response was not returned as Insecure without AD" >&2
  printf '%s\n' "$sha1_signed_answer" >&2
  exit 1
fi

for bogus_case in \
  invalid-signature-message \
  inception-in-future \
  expiration-in-past \
  invalid-key-flag \
  ds-key-missmatch; do
  bogus_answer="$(query "test.$bogus_case.naughty-nameserver.com" A)"
  if ! grep -Eq 'status: SERVFAIL' <<<"$bogus_answer"; then
    echo "Bogus DNSSEC case '$bogus_case' was not rejected" >&2
    printf '%s\n' "$bogus_answer" >&2
    exit 1
  fi
done

wildcard_nsec="$(query test.wildcard-with-nsec.naughty-nameserver.com A)"
if ! grep -Eq 'status: NOERROR' <<<"$wildcard_nsec" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$wildcard_nsec" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]+192[.]0[.]2[.]53([[:space:]]|$)' <<<"$wildcard_nsec" \
  || ! grep -Eq 'RRSIG[[:space:]]+A[[:space:]]+13[[:space:]]+3([[:space:]]|$)' <<<"$wildcard_nsec" \
  || ! grep -Eq '[[:space:]]NSEC[[:space:]]' <<<"$wildcard_nsec" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC' <<<"$wildcard_nsec"; then
  echo "signed wildcard positive answer with NSEC proof was not authenticated" >&2
  printf '%s\n' "$wildcard_nsec" >&2
  exit 1
fi

wildcard_nsec3="$(query test.wildcard-with-nsec3.naughty-nameserver.com A)"
if ! grep -Eq 'status: NOERROR' <<<"$wildcard_nsec3" \
  || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' <<<"$wildcard_nsec3" \
  || ! grep -Eq '[[:space:]]IN[[:space:]]+A[[:space:]]+192[.]0[.]2[.]53([[:space:]]|$)' <<<"$wildcard_nsec3" \
  || ! grep -Eq 'RRSIG[[:space:]]+A[[:space:]]+13[[:space:]]+3([[:space:]]|$)' <<<"$wildcard_nsec3" \
  || ! grep -Eq '[[:space:]]NSEC3[[:space:]]' <<<"$wildcard_nsec3" \
  || ! grep -Eq 'RRSIG[[:space:]]+NSEC3' <<<"$wildcard_nsec3"; then
  echo "signed wildcard positive answer with NSEC3 proof was not authenticated" >&2
  printf '%s\n' "$wildcard_nsec3" >&2
  exit 1
fi

echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "working_tree_dirty=$(git -C "$ROOT_DIR" status --porcelain | wc -l | tr -d ' ')"
echo "forwarder=$RDNS_DNSSEC_FORWARDER"
echo "valid_zones=${VALID_ZONES[*]}"
echo "bogus_zone=$BOGUS_ZONE"
echo "authenticated_nxdomain_nsec=doesnotexist.isc.org"
echo "authenticated_nodata_nsec=www.ietf.org/MX"
echo "authenticated_nxdomain_nsec3=doesnotexist.nsec3.uk"
echo "authenticated_nodata_nsec3=www.nsec3.uk/MX"
echo "authenticated_cname_nxdomain=nxd-rhs-cname.nsec3.uk"
echo "authenticated_cname_nodata=local-cname.nsec3.uk/MX"
echo "authenticated_ds_absence=unsigned.nsec3.uk"
echo "insecure_child_answer=unsigned.nsec3.uk/SOA"
echo "authenticated_ed448=alg-16.nsec3.uk/SOA/AD"
echo "nsec3_optout=doesnotexist.nsec3o-a.nsec3.uk/NXDOMAIN/no-AD"
echo "wildcard_positive_nsec=test.wildcard-with-nsec.naughty-nameserver.com"
echo "wildcard_positive_nsec3=test.wildcard-with-nsec3.naughty-nameserver.com"
echo "authenticated_rrset_algorithms=8,10,13,14,15"
echo "rfc9905_legacy_algorithm_5=no-ad-insecure"
echo "bogus_break_cases=bad-signature,future-inception,expired-signature,invalid-key-flags,ds-key-mismatch"
echo "PASS: Secure, Insecure and Bogus outcomes are classified correctly; RFC 9905 SHA-1 policy, Ed448 Secure and Opt-Out AD handling pass."
