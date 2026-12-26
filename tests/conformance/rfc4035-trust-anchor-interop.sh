#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 4035 section 4.4: trust anchors come from the configuration. BIND serves
# a signed private root, a zone below it, and two signed zones that the root
# does not know. rDNS, BIND and Unbound get the same trust anchors, as DS and
# as DNSKEY records, taken unchanged from the files that the BIND tools write.
# The rDNS with DNSKEY records has a forward zone for one of the two zones.
# All three must give the same status, AD bit and records. An rDNS with the
# anchor of another key, and one with only its packaged anchors, must fail.
# RFC 6840 section 5.8: all three set AD only for a client that sent DO or AD.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-anchor-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-anchor.XXXXXX")"
mkdir "$WORK_DIR/zones"
chmod 755 "$WORK_DIR"
chmod 777 "$WORK_DIR/zones"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in auth ds dnskey wrong packaged bind unbound; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -20 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

write_zone() {
  { printf '$TTL 300\n%s SOA ns.test. hostmaster.test. 1 3600 900 604800 60\n%s NS ns.test.\n' "$1" "$1"; cat; } > "$WORK_DIR/zones/$2.zone"
}
write_zone . root <<'ZONE'
test. NS ns.test.
unsigned. NS ns.test.
ns.test. A 192.0.2.1
ZONE
write_zone test. test <<'ZONE'
ns.test. A 192.0.2.1
www.test. A 192.0.2.2
ZONE
write_zone unsigned. unsigned <<'ZONE'
www.unsigned. A 192.0.2.3
ZONE
write_zone corp.internal. corp <<'ZONE'
www.corp.internal. A 192.0.2.4
alias.corp.internal. CNAME www.corp.internal.
sub.corp.internal. NS ns.test.
ZONE
write_zone sub.corp.internal. sub <<'ZONE'
www.sub.corp.internal. A 192.0.2.5
ZONE
write_zone lab.internal. lab <<'ZONE'
www.lab.internal. A 192.0.2.6
ZONE
cat > "$WORK_DIR/auth.conf" <<'CONF'
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; minimal-responses yes; dnssec-validation no; pid-file "/tmp/named.pid"; };
zone "." { type primary; file "/work/zones/root.zone.signed"; };
zone "test" { type primary; file "/work/zones/test.zone.signed"; };
zone "unsigned" { type primary; file "/work/zones/unsigned.zone"; };
zone "corp.internal" { type primary; file "/work/zones/corp.zone.signed"; };
zone "sub.corp.internal" { type primary; file "/work/zones/sub.zone.signed"; };
zone "lab.internal" { type primary; file "/work/zones/lab.zone.signed"; };
CONF
chmod 644 "$WORK_DIR"/*.conf "$WORK_DIR"/zones/*
docker run --rm --platform linux/amd64 -v "$WORK_DIR/zones:/zones" -w /zones --user root --entrypoint sh "$BIND_IMAGE" -ec '
  keys() { dnssec-keygen -q -a "$1" -f KSK "$2" >/dev/null; dnssec-keygen -q -a "$1" "$2" >/dev/null; }
  keys ECDSAP256SHA256 test
  keys ECDSAP256SHA256 sub.corp.internal
  keys ED25519 corp.internal
  keys ECDSAP256SHA256 .
  # One key without the SEP flag for the whole zone.
  dnssec-keygen -q -a ECDSAP384SHA384 lab.internal >/dev/null
  dnssec-signzone -q -S -o test test.zone >/dev/null
  dnssec-signzone -q -S -o sub.corp.internal sub.zone >/dev/null
  cat dsset-test. >> root.zone
  cat dsset-sub.corp.internal. >> corp.zone
  dnssec-signzone -q -S -3 - -H 0 -o corp.internal corp.zone >/dev/null
  dnssec-signzone -q -S -z -o lab.internal lab.zone >/dev/null
  dnssec-signzone -q -S -o . root.zone >/dev/null
  for zone in . corp.internal. lab.internal.; do
    for key in K$zone+*.key; do
      if [ "$zone" = lab.internal. ] || grep -q "DNSKEY 257" "$key"; then
        grep -v "^;" "$key" >> dnskey.anchors
        digest=SHA-256; [ "$zone" != corp.internal. ] || digest=SHA-384
        dnssec-dsfromkey -a "$digest" "$key" >> ds.anchors
      fi
    done
  done
  dnssec-keygen -q -a ED25519 -f KSK -K /tmp corp.internal >/dev/null
  grep "DNSKEY 257" dnskey.anchors | grep "^\. " > wrong.anchors
  grep -hv "^;" /tmp/Kcorp.internal.+*.key >> wrong.anchors
  chmod 644 ./*.signed ./*.anchors'

python3 -I - "$WORK_DIR" <<'PY'
import json, sys
from pathlib import Path
work = Path(sys.argv[1])
def entries(name):
    return (work / f"zones/{name}.anchors").read_text().splitlines()
assert len(entries("ds")) == len(entries("dnskey")) == 3, (entries("ds"), entries("dnskey"))
for role in ("ds", "dnskey", "wrong"):
    # A JSON array of strings is also a TOML array.
    (work / f"{role}.setting").write_text(f"dnssec_trust_anchors = {json.dumps(entries(role))}\n")
(work / "packaged.setting").write_text("")
with (work / "bind-anchors.conf").open("w") as conf:
    conf.write("trust-anchors {\n")
    for line in entries("ds"):
        fields = line.split()
        tag, algorithm, digest_type, *digest = fields[fields.index("DS") + 1:]
        conf.write(f'  {fields[0]} static-ds {tag} {algorithm} {digest_type} "{"".join(digest)}";\n')
    conf.write("};\n")
(work / "unbound-anchors").write_text("".join(f'  trust-anchor: "{line}"\n' for line in entries("dnskey")))
PY

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
docker run --platform linux/amd64 -d --name "$RUN_ID-auth" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/auth.conf >/dev/null
server="$(address auth)"
for role in ds dnskey wrong packaged; do
  cat > "$WORK_DIR/$role.toml" <<CONF
[server]
mode = "resolver"
pidfile = "/tmp/rdns.pid"
[resolver]
forwarders = ["$server:53"]
$(cat "$WORK_DIR/$role.setting")
$( [[ "$role" != dnskey ]] || printf '[[resolver.forward_zones]]\nname = "corp.internal"\nforwarders = ["%s:53"]' "$server" )
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONF
done
cat - "$WORK_DIR/bind-anchors.conf" > "$WORK_DIR/bind.conf" <<CONF
options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion yes; allow-query { any; }; allow-recursion { any; }; dnssec-validation yes; empty-zones-enable no; forward only; forwarders { $server; }; pid-file "/tmp/named.pid"; };
CONF
{
  printf 'server:\n  username: ""\n  chroot: ""\n  directory: "/"\n  pidfile: ""\n  interface: 0.0.0.0@53\n  do-ip6: no\n  do-daemonize: no\n  use-syslog: no\n  access-control: 0.0.0.0/0 allow\n  module-config: "validator iterator"\n  local-zone: "test." nodefault\n  local-zone: "internal." nodefault\n'
  cat "$WORK_DIR/unbound-anchors"
  printf 'forward-zone:\n  name: "."\n  forward-addr: %s\n' "$server"
} > "$WORK_DIR/unbound.conf"
chmod 644 "$WORK_DIR"/*.toml "$WORK_DIR"/*.conf
for role in ds dnskey wrong packaged; do
  docker run -d --name "$RUN_ID-$role" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
    --entrypoint rdns "$RDNS_IMAGE" -c "/work/$role.toml" >/dev/null
done
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/bind.conf >/dev/null
docker run -d --name "$RUN_ID-unbound" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null

query() { local name="$1"; shift; docker exec "$RUN_ID-auth" dig "@$(address "$name")" +tries=1 +time=8 "$@" 2>&1 || true; }
for name in ds dnskey wrong packaged bind unbound; do
  ready=0
  for _ in $(seq 1 40); do
    # With CD the answer does not depend on the trust anchors.
    if query "$name" +time=1 +cd www.test A | grep -q '192\.0\.2\.2'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$name did not become ready: $(query "$name" +cd www.test A)"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound" unbound -V 2>&1 | head -1)"

# Status, AD, and the records without TTL and signatures.
outline() {
  query "$@" +dnssec +noall +comments +answer +authority | awk '
    /status:/ { sub(/.*status: /, ""); sub(/,.*/, ""); print; next }
    /^;; flags:/ { print ($0 ~ / ad[ ;]/) ? "ad" : "no ad"; next }
    !/^;/ && NF && $4 != "RRSIG" { $2 = "TTL"; $1 = $1; print }' | LC_ALL=C sort
}
expect() {
  local name="$1" owner="$2" type="$3" status="$4" ad="$5"
  outline "$name" "$owner" "$type" > "$WORK_DIR/$name.out"
  { grep -qx "$status" "$WORK_DIR/$name.out" && grep -qx "${ad/-/ }" "$WORK_DIR/$name.out"; } \
    || fail "$name, $owner $type: expected $status, $ad: $(cat "$WORK_DIR/$name.out")"
}
count=0
while read -r owner type status ad wrong; do
  for name in bind unbound ds dnskey; do
    expect "$name" "$owner" "$type" "$status" "$ad"
    diff -u "$WORK_DIR/bind.out" "$WORK_DIR/$name.out" >&2 || fail "$name, $owner $type: differs from BIND"
  done
  case "$wrong" in
    fails) expect wrong "$owner" "$type" SERVFAIL no-ad ;;
    works) expect wrong "$owner" "$type" "$status" "$ad" ;;
  esac
  expect packaged "$owner" "$type" SERVFAIL no-ad
  count=$((count + 1))
done <<'CASES'
www.test A NOERROR ad works
gone.test A NXDOMAIN ad works
www.unsigned A NOERROR no-ad works
www.corp.internal A NOERROR ad fails
www.corp.internal MX NOERROR ad fails
gone.corp.internal A NXDOMAIN ad fails
alias.corp.internal A NOERROR ad fails
www.sub.corp.internal A NOERROR ad fails
gone.sub.corp.internal A NXDOMAIN ad fails
CASES
echo "PASS $count answers with configured DS and DNSKEY trust anchors equal to BIND and Unbound"
for name in bind unbound ds dnskey; do expect "$name" www.lab.internal A NOERROR ad; done
echo "PASS an anchor without the SEP flag is used"

# RFC 6840 section 5.8: AD is for a client that set DO or AD.
while read -r expected flags; do
  for name in bind unbound ds dnskey; do
    for owner in www.test gone.test; do
      # shellcheck disable=SC2086
      reply="$(query "$name" $flags "$owner" A)"
      grep -q 'status: N[OX]' <<< "$reply" || fail "$name, $owner with $flags: $reply"
      ad=no-ad; if grep -Eq '^;; flags:.* ad[ ;]' <<< "$reply"; then ad=ad; fi
      [[ "$ad" == "$expected" ]] || fail "$name, $owner with $flags: expected $expected: $reply"
    done
  done
done <<'CASES'
no-ad +noadflag +nodnssec
no-ad +noadflag +nodnssec +noedns
ad +adflag +nodnssec
ad +adflag +nodnssec +noedns
ad +noadflag +dnssec
CASES
echo "PASS AD is set only for a client that sends DO or AD"

for entry in "corp.internal. DS 1 5 2 $(printf '00%.0s' {1..32})" "corp.internal. A 192.0.2.1" "corp.internal. DNSKEY 257 3 15 AAAA"; do
  sed "s|^dnssec_trust_anchors = .*|dnssec_trust_anchors = [\"$entry\"]|" "$WORK_DIR/ds.toml" > "$WORK_DIR/refused.toml"
  chmod 644 "$WORK_DIR/refused.toml"
  output="$(docker run --rm --network none --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
    --entrypoint timeout "$RDNS_IMAGE" 10 rdns -c /work/refused.toml 2>&1)" && fail "rDNS started with $entry"
  grep -q 'dnssec_trust_anchors entry' <<< "$output" || fail "$entry: $output"
done
echo "PASS rDNS does not start with an anchor that it cannot use"
