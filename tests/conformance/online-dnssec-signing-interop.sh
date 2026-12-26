#!/usr/bin/env bash
set -Eeuo pipefail

# Offline independent interoperability suite for Wave 4B online authoritative
# DNSSEC signing (RFC 4035 / RFC 5155 / RFC 6781 / RFC 9077 / RFC 9276).
#
# rDNS loads unsigned .test master zone files and signs them online using:
#   1. Ed25519 (Algorithm 15) + NSEC
#   2. ECDSA P-256/SHA-256 (Algorithm 13) + NSEC3 (0 iterations)
#   3. Ed25519 (Algorithm 15) + NSEC3 Opt-Out
#   4. RSA/SHA-256 (Algorithm 8) + NSEC3 (0 iterations)
#
# Pinned BIND 9.20.30 (delv over UDP and TCP) and Unbound 1.26.2 (validating
# resolver checking AD=1) independently validate positive answers, wildcards,
# NXDOMAIN, NODATA, empty non-terminals, and unsigned delegations, plus
# negative tampered-trust-anchor controls that must fail validation.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0"
UNBOUND_IMAGE_DIGEST="sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
DELV_TIMEOUT="${RDNS_DELV_TIMEOUT:-15}"

IMAGE="rdns-online-dnssec-conformance:$$"
OWN_IMAGE=1
if [[ -n "${RDNS_PREBUILT_IMAGE:-}" ]]; then
  IMAGE="$RDNS_PREBUILT_IMAGE"
  OWN_IMAGE=0
fi

NETWORK="rdns-online-dnssec-$$"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-online-dnssec.XXXXXX")"
WORK_DIR="$(python3 -c 'import os,sys; print(os.path.realpath(sys.argv[1]))' "$WORK_DIR")"
chmod 0755 "$WORK_DIR"

RDNS_ED25519_NSEC="rdns-sign-ed25519-nsec-$$"
RDNS_ECDSA_NSEC3="rdns-sign-ecdsa-nsec3-$$"
RDNS_ED25519_OPTOUT="rdns-sign-ed25519-optout-$$"
RDNS_RSA_NSEC3="rdns-sign-rsa-nsec3-$$"
RDNS_FORWARDER="rdns-sign-forwarder-$$"
UNBOUND_GOOD="unbound-sign-good-$$"
UNBOUND_BAD="unbound-sign-bad-$$"
CONTAINERS=(
  "$RDNS_ED25519_NSEC"
  "$RDNS_ECDSA_NSEC3"
  "$RDNS_ED25519_OPTOUT"
  "$RDNS_RSA_NSEC3"
  "$RDNS_FORWARDER"
  "$UNBOUND_GOOD"
  "$UNBOUND_BAD"
)

cleanup() {
  local exit_code=$?
  trap - EXIT
  if (( exit_code != 0 )); then
    for c in "${CONTAINERS[@]}"; do
      echo "=== logs: $c ===" >&2
      docker logs "$c" 2>&1 || true
    done
  fi
  for c in "${CONTAINERS[@]}"; do
    docker rm -f "$c" >/dev/null 2>&1 || true
  done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( OWN_IMAGE == 1 )); then
    docker image rm "$IMAGE" >/dev/null 2>&1 || true
  fi
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

UNBOUND_REPO_DIGESTS="$(docker image inspect --format '{{json .RepoDigests}}' "$UNBOUND_IMAGE")"
if [[ "$UNBOUND_REPO_DIGESTS" != *"$UNBOUND_IMAGE_DIGEST"* ]]; then
  echo "Cached Unbound image digest does not match pinned digest" >&2
  echo "expected=$UNBOUND_IMAGE_DIGEST actual=$UNBOUND_REPO_DIGESTS" >&2
  exit 1
fi

if (( OWN_IMAGE == 1 )); then
  docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null
fi

docker network create --internal "$NETWORK" >/dev/null

write_unsigned_zone() {
  local path="$1"
  local origin="$2"
  cat > "$path" <<ZONE
\$ORIGIN ${origin}
\$TTL 300
@           IN SOA ns1.${origin} hostmaster.${origin} 2026121701 3600 900 604800 120
@           IN NS  ns1.${origin}
ns1         IN A   192.0.2.53
www         IN A   192.0.2.80
www         IN AAAA 2001:db8::80
mail        IN MX  10 mailhost.${origin}
mailhost    IN A   192.0.2.25
alias       IN CNAME www.${origin}
*.wild      IN TXT "wildcard-signed-online"
deep.ent    IN A   192.0.2.99
deleg       IN NS  ns1.deleg.${origin}
ns1.deleg   IN A   192.0.2.200
; Mixed case: the signed NSEC and HTTPS RDATA keep it (RFC 3597 7, RFC 6840 5.1).
Mixed-Host  IN HTTPS 1 Svc-Target.${origin}
Mixed-Host  IN TYPE62347 \\# 3 414243
ZONE
}

write_rdns_config() {
  local cfg_path="$1"
  local algorithm="$2"
  local denial="$3"
  local opt_out="$4"
  cat > "$cfg_path" <<CONFIG
[server]
mode = "authoritative"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"

[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"

[authoritative.dnssec]
enabled = true
key_directory = "/var/run/rdns/keys"
algorithm = "${algorithm}"
denial = "${denial}"
nsec3_iterations = 0
nsec3_opt_out = ${opt_out}
nsec3_salt_hex = ""
signature_validity_secs = 86400
resign_before_expiry_secs = 3600
dnskey_ttl = 300

[security]
sandbox = false
rate_limit = 10000
rrl_responses_per_second = 0

[logging]
level = "info"
format = "json"
CONFIG
}

mkdir -p "$WORK_DIR/ed25519-nsec/zones" "$WORK_DIR/ecdsa-nsec3/zones" "$WORK_DIR/ed25519-optout/zones" "$WORK_DIR/rsa-nsec3/zones" "$WORK_DIR/unbound-good" "$WORK_DIR/unbound-bad" "$WORK_DIR/delv"
chmod 0755 "$WORK_DIR/ed25519-nsec" "$WORK_DIR/ecdsa-nsec3" "$WORK_DIR/ed25519-optout" "$WORK_DIR/rsa-nsec3" "$WORK_DIR/unbound-good" "$WORK_DIR/unbound-bad" "$WORK_DIR/delv"

write_unsigned_zone "$WORK_DIR/ed25519-nsec/zones/ed25519-nsec.test.zone" "ed25519-nsec.test."
write_rdns_config "$WORK_DIR/ed25519-nsec/rdns.toml" "ed25519" "nsec" "false"

write_unsigned_zone "$WORK_DIR/ecdsa-nsec3/zones/ecdsa-nsec3.test.zone" "ecdsa-nsec3.test."
write_rdns_config "$WORK_DIR/ecdsa-nsec3/rdns.toml" "ecdsa-p256-sha256" "nsec3" "false"

write_unsigned_zone "$WORK_DIR/rsa-nsec3/zones/rsa-nsec3.test.zone" "rsa-nsec3.test."
write_rdns_config "$WORK_DIR/rsa-nsec3/rdns.toml" "rsa-sha256" "nsec3" "false"

write_unsigned_zone "$WORK_DIR/ed25519-optout/zones/ed25519-optout.test.zone" "ed25519-optout.test."
# This zone asks its parent to remove the DS records (RFC 8078 section 4).
echo '@ IN CDS 0 0 0 0' >> "$WORK_DIR/ed25519-optout/zones/ed25519-optout.test.zone"
write_rdns_config "$WORK_DIR/ed25519-optout/rdns.toml" "ed25519" "nsec3" "true"

start_rdns() {
  local name="$1"
  local dir="$2"
  docker run -d --name "$name" --network "$NETWORK" \
    -v "$dir/rdns.toml:/etc/rdns/rdns.toml:ro" \
    -v "$dir/zones:/etc/rdns/zones:ro" \
    "$IMAGE" -c /etc/rdns/rdns.toml >/dev/null
}

start_rdns "$RDNS_ED25519_NSEC" "$WORK_DIR/ed25519-nsec"
start_rdns "$RDNS_ECDSA_NSEC3" "$WORK_DIR/ecdsa-nsec3"
start_rdns "$RDNS_ED25519_OPTOUT" "$WORK_DIR/ed25519-optout"
start_rdns "$RDNS_RSA_NSEC3" "$WORK_DIR/rsa-nsec3"

IP_ED25519_NSEC="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_ED25519_NSEC")"
IP_ECDSA_NSEC3="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_ECDSA_NSEC3")"
IP_ED25519_OPTOUT="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_ED25519_OPTOUT")"
IP_RSA_NSEC3="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_RSA_NSEC3")"

bind_run() {
  docker run --rm --network "$NETWORK" --entrypoint "$1" \
    -v "$WORK_DIR/delv:/delv:ro" \
    "$BIND_IMAGE" "${@:2}"
}

wait_for_dnskey() {
  local ip="$1"
  local zone="$2"
  local out=""
  for _ in $(seq 1 40); do
    out="$(bind_run dig @"$ip" -p 1053 +dnssec +short +time=2 +tries=1 "$zone" DNSKEY 2>/dev/null || true)"
    if echo "$out" | grep -qE '^257 '; then
      return 0
    fi
    sleep 0.25
  done
  echo "Timed out waiting for KSK DNSKEY on $ip for $zone (last: $out)" >&2
  return 1
}

wait_for_dnskey "$IP_ED25519_NSEC" "ed25519-nsec.test."
wait_for_dnskey "$IP_ECDSA_NSEC3" "ecdsa-nsec3.test."
wait_for_dnskey "$IP_ED25519_OPTOUT" "ed25519-optout.test."
wait_for_dnskey "$IP_RSA_NSEC3" "rsa-nsec3.test."

# Verify 0600 permissions on persisted key bundles inside each rDNS container.
for c in "$RDNS_ED25519_NSEC" "$RDNS_ECDSA_NSEC3" "$RDNS_ED25519_OPTOUT" "$RDNS_RSA_NSEC3"; do
  modes="$(docker exec "$c" sh -c 'stat -c "%a %n" /var/run/rdns/keys/*.json')"
  echo "$modes" | grep -q '^600 ' || { echo "Key bundle mode is not 0600 in $c: $modes" >&2; exit 1; }
  echo "PASS key_permissions_0600 container=$c"
done

# Extract KSK DNSKEYs for delv trust-anchors and Unbound trust-anchor files.
extract_anchors() {
  local ip="$1"
  local zone="$2"
  local alg_expected="$3"
  local delv_ta="$4"
  local unbound_ta="$5"
  local bad_delv_ta="$6"
  local bad_unbound_ta="$7"

  local raw_ksk
  raw_ksk="$(bind_run dig @"$ip" -p 1053 +short +time=2 +tries=1 "$zone" DNSKEY | awk '$1 == 257 { print; exit }')"
  if [[ -z "$raw_ksk" ]]; then
    echo "No KSK (flags 257) returned by $ip for $zone" >&2
    exit 1
  fi
  local flags proto alg pubkey
  read -r flags proto alg pubkey <<< "$raw_ksk"
  pubkey="${pubkey// /}"
  if [[ "$alg" != "$alg_expected" ]]; then
    echo "Expected DNSKEY algorithm $alg_expected for $zone, got $alg" >&2
    exit 1
  fi

  cat > "$delv_ta" <<TA
trust-anchors {
  "${zone}" static-key ${flags} ${proto} ${alg} "${pubkey}";
};
TA

  # Tampered key: change a byte near the end, which in an RSA key is part of
  # the modulus.
  local tampered_pubkey
  tampered_pubkey="$(python3 - "$pubkey" <<'PY'
import base64, sys
raw = bytearray(base64.b64decode(sys.argv[1]))
raw[-2] ^= 0xFF
print(base64.b64encode(bytes(raw)).decode())
PY
)"
  cat > "$bad_delv_ta" <<TA
trust-anchors {
  "${zone}" static-key ${flags} ${proto} ${alg} "${tampered_pubkey}";
};
TA

  printf '%s IN DNSKEY %s %s %s %s\n' "$zone" "$flags" "$proto" "$alg" "$pubkey" >> "$unbound_ta"
  printf '%s IN DNSKEY %s %s %s %s\n' "$zone" "$flags" "$proto" "$alg" "$tampered_pubkey" >> "$bad_unbound_ta"
}

: > "$WORK_DIR/unbound-good/anchors.key"
: > "$WORK_DIR/unbound-bad/anchors.key"

extract_anchors "$IP_ED25519_NSEC" "ed25519-nsec.test." "15" \
  "$WORK_DIR/delv/ed25519-nsec.ta" "$WORK_DIR/unbound-good/anchors.key" \
  "$WORK_DIR/delv/ed25519-nsec.bad.ta" "$WORK_DIR/unbound-bad/anchors.key"

extract_anchors "$IP_ECDSA_NSEC3" "ecdsa-nsec3.test." "13" \
  "$WORK_DIR/delv/ecdsa-nsec3.ta" "$WORK_DIR/unbound-good/anchors.key" \
  "$WORK_DIR/delv/ecdsa-nsec3.bad.ta" "$WORK_DIR/unbound-bad/anchors.key"

extract_anchors "$IP_ED25519_OPTOUT" "ed25519-optout.test." "15" \
  "$WORK_DIR/delv/ed25519-optout.ta" "$WORK_DIR/unbound-good/anchors.key" \
  "$WORK_DIR/delv/ed25519-optout.bad.ta" "$WORK_DIR/unbound-bad/anchors.key"

extract_anchors "$IP_RSA_NSEC3" "rsa-nsec3.test." "8" \
  "$WORK_DIR/delv/rsa-nsec3.ta" "$WORK_DIR/unbound-good/anchors.key" \
  "$WORK_DIR/delv/rsa-nsec3.bad.ta" "$WORK_DIR/unbound-bad/anchors.key"

# 1. Independent BIND 9.20.30 delv validation across UDP and TCP.
run_delv_suite() {
  local ip="$1"
  local zone="$2"
  local ta_file="$3"
  local bad_ta_file="$4"
  local label="$5"
  local expect_cds=" 2 "
  local expect_cdnskey="257 3"
  if [[ "$label" == "ed25519-optout" ]]; then
    expect_cds="CDS[[:space:]]0 0 0 00$"
    expect_cdnskey="CDNSKEY[[:space:]]0 3 0 AA=="
  fi

  for transport in "" "+tcp"; do
    local tname="udp"
    [[ -n "$transport" ]] && tname="tcp"

    # Positive A, AAAA, MX, CNAME, SOA, DNSKEY, CDS, CDNSKEY
    for spec in \
      "www.${zone}:A:192.0.2.80" \
      "www.${zone}:AAAA:2001:db8::80" \
      "mail.${zone}:MX:10 mailhost.${zone}" \
      "alias.${zone}:CNAME:www.${zone}" \
      "mixed-host.${zone}:HTTPS:1 Svc-Target.${zone}" \
      "mixed-host.${zone}:TYPE62347:414243" \
      "${zone}:SOA:2026121701" \
      "${zone}:DNSKEY:257 3" \
      "${zone}:CDNSKEY:${expect_cdnskey}" \
      "${zone}:CDS:${expect_cds}"
    do
      IFS=: read -r qname qtype expect <<< "$spec"
      out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" +rtrace $transport "$qname" "$qtype" 2>&1)"
      echo "$out" | grep -q "; fully validated" || { echo "delv failed ($label $tname $qname $qtype): $out" >&2; exit 1; }
      echo "$out" | grep -q "$expect" || { echo "delv missing expected '$expect' ($label $tname $qname $qtype): $out" >&2; exit 1; }
    done

    # Wildcard positive (must validate expanded RRSIG + closer-match denial proof).
    # Under NSEC3 Opt-Out (RFC 5155 §9.2), a next-closer cover with the Opt-Out bit set
    # is legitimately Insecure ("; unsigned answer") rather than Secure.
    out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" $transport "foo.wild.${zone}" TXT 2>&1)"
    if [[ "$label" == "ed25519-optout" ]]; then
      echo "$out" | grep -q "; unsigned answer" || { echo "delv opt-out wildcard expected unsigned answer ($label $tname): $out" >&2; exit 1; }
    else
      echo "$out" | grep -q "; fully validated" || { echo "delv wildcard failed ($label $tname): $out" >&2; exit 1; }
    fi
    echo "$out" | grep -q "wildcard-signed-online" || { echo "delv wildcard data mismatch ($label $tname): $out" >&2; exit 1; }

    # Authenticated NXDOMAIN
    out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" $transport "does-not-exist.${zone}" A 2>&1)"
    echo "$out" | grep -q "; negative response, fully validated" || { echo "delv NXDOMAIN failed ($label $tname): $out" >&2; exit 1; }

    # Authenticated NXDOMAIN whose NSEC names Mixed-Host as the next owner
    out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" $transport "middle.${zone}" A 2>&1)"
    echo "$out" | grep -q "; negative response, fully validated" || { echo "delv mixed-case NXDOMAIN failed ($label $tname): $out" >&2; exit 1; }

    # Authenticated NODATA
    out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" $transport "www.${zone}" TXT 2>&1)"
    echo "$out" | grep -q "; negative response, fully validated" || { echo "delv NODATA failed ($label $tname): $out" >&2; exit 1; }

    # Authenticated Empty Non-Terminal NODATA
    out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${ta_file}" +root="$zone" $transport "ent.${zone}" A 2>&1)"
    echo "$out" | grep -q "; negative response, fully validated" || { echo "delv ENT NODATA failed ($label $tname): $out" >&2; exit 1; }

    # RFC 2308 section 3: the SOA of a negative answer, and its RRSIG, have
    # the lower of the SOA TTL (300) and MINIMUM (120).
    for query in "does-not-exist.${zone} A" "www.${zone} TXT"; do
      # shellcheck disable=SC2086
      out="$(bind_run dig @"$ip" -p 1053 +dnssec +norecurse +noall +authority $transport $query)"
      soa_ttls="$(awk '$4 == "SOA" || ($4 == "RRSIG" && $5 == "SOA") { print $4 "=" $2 }' <<< "$out" | sort | tr '\n' ' ')"
      [[ "$soa_ttls" == "RRSIG=120 SOA=120 " ]] || { echo "negative SOA TTLs ($label $tname $query): $soa_ttls $out" >&2; exit 1; }
    done

    echo "PASS delv_suite profile=$label transport=$tname"
  done

  # Negative break-test: tampered trust anchor MUST fail validation.
  set +e
  bad_out="$(bind_run delv @"$ip" -p 1053 -a "/delv/${bad_ta_file}" +root="$zone" "www.${zone}" A 2>&1)"
  bad_rc=$?
  set -e
  if echo "$bad_out" | grep -q "; fully validated"; then
    echo "BREAK-TEST FAILED: delv accepted tampered trust anchor for $label: $bad_out" >&2
    exit 1
  fi
  if (( bad_rc == 0 )) && ! echo "$bad_out" | grep -qiE "no valid RRSIG|resolution failed|not valid"; then
    echo "BREAK-TEST FAILED: delv did not reject tampered trust anchor for $label (rc=$bad_rc): $bad_out" >&2
    exit 1
  fi
  echo "PASS delv_tampered_anchor_rejected profile=$label"
}

run_delv_suite "$IP_ED25519_NSEC" "ed25519-nsec.test." "ed25519-nsec.ta" "ed25519-nsec.bad.ta" "ed25519-nsec"
run_delv_suite "$IP_ECDSA_NSEC3" "ecdsa-nsec3.test." "ecdsa-nsec3.ta" "ecdsa-nsec3.bad.ta" "ecdsa-nsec3"
run_delv_suite "$IP_ED25519_OPTOUT" "ed25519-optout.test." "ed25519-optout.ta" "ed25519-optout.bad.ta" "ed25519-optout"
run_delv_suite "$IP_RSA_NSEC3" "rsa-nsec3.test." "rsa-nsec3.ta" "rsa-nsec3.bad.ta" "rsa-nsec3"

# 2. Independent Unbound 1.26.2 validating resolver check (AD=1 for good anchors, SERVFAIL for bad anchors).
write_unbound_conf() {
  local dir="$1"
  cat > "$dir/unbound.conf" <<CONF
server:
    interface: 0.0.0.0@5353
    access-control: 0.0.0.0/0 allow
    do-ip4: yes
    do-ip6: no
    do-udp: yes
    do-tcp: yes
    use-syslog: no
    logfile: ""
    verbosity: 1
    chroot: ""
    username: ""
    harden-glue: yes
    harden-dnssec-stripped: yes
    trust-anchor-file: "/etc/unbound/anchors.key"
    domain-insecure: "deleg.ed25519-nsec.test."
    domain-insecure: "deleg.ecdsa-nsec3.test."
    domain-insecure: "deleg.ed25519-optout.test."
    domain-insecure: "deleg.rsa-nsec3.test."
    local-zone: "test." nodefault
    do-not-query-localhost: no

stub-zone:
    name: "ed25519-nsec.test."
    stub-addr: ${IP_ED25519_NSEC}@1053

stub-zone:
    name: "ecdsa-nsec3.test."
    stub-addr: ${IP_ECDSA_NSEC3}@1053

stub-zone:
    name: "ed25519-optout.test."
    stub-addr: ${IP_ED25519_OPTOUT}@1053

stub-zone:
    name: "rsa-nsec3.test."
    stub-addr: ${IP_RSA_NSEC3}@1053
CONF
}

write_unbound_conf "$WORK_DIR/unbound-good"
write_unbound_conf "$WORK_DIR/unbound-bad"

docker run -d --name "$UNBOUND_GOOD" --network "$NETWORK" \
  -v "$WORK_DIR/unbound-good/unbound.conf:/etc/unbound/unbound.conf:ro" \
  -v "$WORK_DIR/unbound-good/anchors.key:/etc/unbound/anchors.key:ro" \
  --entrypoint unbound "$UNBOUND_IMAGE" -d -c /etc/unbound/unbound.conf >/dev/null

docker run -d --name "$UNBOUND_BAD" --network "$NETWORK" \
  -v "$WORK_DIR/unbound-bad/unbound.conf:/etc/unbound/unbound.conf:ro" \
  -v "$WORK_DIR/unbound-bad/anchors.key:/etc/unbound/anchors.key:ro" \
  --entrypoint unbound "$UNBOUND_IMAGE" -d -c /etc/unbound/unbound.conf >/dev/null

IP_UNBOUND_GOOD="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_GOOD")"
IP_UNBOUND_BAD="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_BAD")"

for ip in "$IP_UNBOUND_GOOD" "$IP_UNBOUND_BAD"; do
  ready=0
  for _ in $(seq 1 40); do
    if bind_run dig @"$ip" -p 5353 +time=2 +tries=1 version.bind TXT CH >/dev/null 2>&1; then
      ready=1
      break
    fi
    sleep 0.25
  done
  if (( ready == 0 )); then
    echo "Timed out waiting for Unbound at $ip" >&2
    exit 1
  fi
done

check_unbound_ad() {
  local zone="$1"
  local qname="$2"
  local qtype="$3"
  local expect_status="$4"
  local out
  out="$(bind_run dig @"$IP_UNBOUND_GOOD" -p 5353 +dnssec +time=3 +tries=1 "$qname" "$qtype")"
  echo "$out" | grep -q "status: ${expect_status}" || { echo "Unbound unexpected status for $qname $qtype: $out" >&2; exit 1; }
  echo "$out" | grep -qE "flags:.* ad[; ]" || { echo "Unbound did not set AD=1 for $qname $qtype: $out" >&2; exit 1; }
}

check_unbound_insecure() {
  local zone="$1"
  local qname="$2"
  local qtype="$3"
  local expect_status="$4"
  local out
  out="$(bind_run dig @"$IP_UNBOUND_GOOD" -p 5353 +dnssec +time=3 +tries=1 "$qname" "$qtype")"
  echo "$out" | grep -q "status: ${expect_status}" || { echo "Unbound unexpected status for opt-out $qname $qtype: $out" >&2; exit 1; }
  if echo "$out" | grep -qE "flags:.* ad[; ]"; then
    echo "RFC 5155 §9.2 violation: Unbound set AD=1 on opt-out $qname $qtype: $out" >&2
    exit 1
  fi
}

for zone in "ed25519-nsec.test." "ecdsa-nsec3.test." "ed25519-optout.test." "rsa-nsec3.test."; do
  check_unbound_ad "$zone" "www.${zone}" A NOERROR
  check_unbound_ad "$zone" "www.${zone}" AAAA NOERROR
  check_unbound_ad "$zone" "alias.${zone}" CNAME NOERROR
  check_unbound_ad "$zone" "mixed-host.${zone}" HTTPS NOERROR
  check_unbound_ad "$zone" "mixed-host.${zone}" TYPE62347 NOERROR
  check_unbound_ad "$zone" "${zone}" CDS NOERROR
  check_unbound_ad "$zone" "${zone}" CDNSKEY NOERROR
  if [[ "$zone" == "ed25519-optout.test." ]]; then
    check_unbound_insecure "$zone" "foo.wild.${zone}" TXT NOERROR
    check_unbound_insecure "$zone" "missing.${zone}" A NXDOMAIN
  else
    check_unbound_ad "$zone" "foo.wild.${zone}" TXT NOERROR
    check_unbound_ad "$zone" "missing.${zone}" A NXDOMAIN
    check_unbound_ad "$zone" "middle.${zone}" A NXDOMAIN
  fi
  check_unbound_ad "$zone" "www.${zone}" TXT NOERROR
  check_unbound_ad "$zone" "ent.${zone}" A NOERROR
  echo "PASS unbound_ad_validated zone=$zone"

  # Negative break-test: Unbound with tampered anchor MUST return SERVFAIL.
  bad_out="$(bind_run dig @"$IP_UNBOUND_BAD" -p 5353 +dnssec +time=3 +tries=1 "www.${zone}" A)"
  echo "$bad_out" | grep -q "status: SERVFAIL" || { echo "BREAK-TEST FAILED: Unbound with tampered anchor did not return SERVFAIL for $zone: $bad_out" >&2; exit 1; }
  echo "PASS unbound_tampered_anchor_servfail zone=$zone"
done

# NSEC3 Opt-Out DS absence check on unsigned delegation (RFC 5155 §7.2.7):
# Must return NOERROR with AD=0 (or AD=1 for provable DS absence in non-optout) and never SERVFAIL.
for zone in "ed25519-nsec.test." "ecdsa-nsec3.test." "ed25519-optout.test." "rsa-nsec3.test."; do
  ds_out="$(bind_run dig @"$IP_UNBOUND_GOOD" -p 5353 +dnssec +time=3 +tries=1 "deleg.${zone}" DS)"
  echo "$ds_out" | grep -q "status: NOERROR" || { echo "Unbound DS absence failed for deleg.$zone: $ds_out" >&2; exit 1; }
  echo "PASS unbound_delegation_ds_absence zone=$zone"
done

# RFC 2308 section 6, RFC 4035 section 3.1.3: behind a resolver that does not
# validate, a validating client gets the denial proof from the cache as well.
mkdir -p "$WORK_DIR/forwarder/zones"
chmod 0755 "$WORK_DIR/forwarder"
cat > "$WORK_DIR/forwarder/rdns.toml" <<CONFIG
[server]
mode = "resolver"
user = "rdns"
group = "rdns"
pidfile = "/var/run/rdns/rdns.pid"
[listeners]
udp = ["0.0.0.0:1053"]
tcp = ["0.0.0.0:1053"]
[resolver]
forwarders = ["${IP_ED25519_NSEC}:1053"]
dnssec = false
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONFIG
start_rdns "$RDNS_FORWARDER" "$WORK_DIR/forwarder"
IP_FORWARDER="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RDNS_FORWARDER")"
wait_for_dnskey "$IP_FORWARDER" "ed25519-nsec.test."
for query in "cached-absent A" "www TXT" "cached.wild TXT"; do
  read -r owner qtype <<< "$query"
  for source in upstream cache; do
    out="$(bind_run dig @"$IP_FORWARDER" -p 1053 +dnssec +noall +authority "$owner.ed25519-nsec.test." "$qtype")"
    grep -q "RRSIG[[:space:]]*NSEC" <<< "$out" || { echo "no NSEC proof from $source for $query: $out" >&2; exit 1; }
    out="$(bind_run delv @"$IP_FORWARDER" -p 1053 +nocdflag -a "/delv/ed25519-nsec.ta" +root="ed25519-nsec.test." "$owner.ed25519-nsec.test." "$qtype" 2>&1)"
    grep -q "fully validated" <<< "$out" || { echo "delv behind a forwarder ($source, $query): $out" >&2; exit 1; }
  done
done
echo "PASS denial_proof_from_the_cache_of_a_non_validating_forwarder"

echo "PASS online-dnssec-signing-interop (Ed25519+NSEC, ECDSA-P256+NSEC3, Ed25519+NSEC3-OptOut, RSASHA256+NSEC3 verified by BIND 9.20.30 delv + Unbound 1.26.2)"
