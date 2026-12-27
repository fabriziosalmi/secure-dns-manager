#!/usr/bin/env bash
# RFC 9460 §4: what servers add to SVCB and HTTPS answers. One signed zone is
# served by rDNS and by BIND, and rDNS must send the records that BIND sends,
# in the answer and for the targets. BIND and Unbound, as validating resolvers
# in front of rDNS, must accept every answer, and rDNS as a validating resolver
# in front of BIND must add the same records.
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-rfc9460-$$"
IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc9460.XXXXXX")"
chmod 0755 "$WORK_DIR"
SERVERS=(bind-auth bind-minimal rdns-auth bind-resolver unbound-resolver rdns-resolver)

cleanup() {
  local exit_code=$?
  for name in "${SERVERS[@]}"; do
    if (( exit_code != 0 )); then
      echo "--- $name" >&2
      docker logs "$RUN_ID-$name" 2>&1 | tail -8 >&2 || true
    fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$IMAGE" >/dev/null 2>&1 || true; fi
  # The keys belong to root.
  docker run --rm --user root --entrypoint rm -v "$WORK_DIR:/work" "$BIND_IMAGE" -rf /work/zones >/dev/null 2>&1 || true
  rm -rf "$WORK_DIR"
  exit "$exit_code"
}
trap cleanup EXIT

[[ -n "${RDNS_PREBUILT_IMAGE:-}" ]] || docker build -t "$IMAGE" "$ROOT_DIR" >/dev/null

mkdir "$WORK_DIR/zones" "$WORK_DIR/served"
cat > "$WORK_DIR/zones/svc.test.zone" <<'ZONE'
$ORIGIN svc.test.
$TTL 300
@ IN SOA ns hostmaster 1 3600 900 604800 300
@ IN NS ns
ns IN A 192.0.2.53
; AliasMode at the apex, then ServiceMode with several endpoints
@ IN HTTPS 0 pool
pool IN HTTPS 1 . alpn=h2,h3 port=8443 ipv4hint=192.0.2.1
pool IN HTTPS 2 backup alpn=h2 mandatory=alpn
pool IN A 192.0.2.1
pool IN AAAA 2001:db8::1
backup IN A 192.0.2.2
backup IN AAAA 2001:db8::2
; a target without records of the same type, and one that is an alias
plain IN HTTPS 0 backup
cname IN HTTPS 1 moved
moved IN CNAME backup
; the owner is an alias
www IN CNAME pool
; SVCB, with a parameter that no software knows
_foo.api IN SVCB 1 backup key65001=opaque
; the target comes from a wildcard, and so does an owner
wildtarget IN HTTPS 1 a.wild
*.wild IN A 192.0.2.4
*.wild IN AAAA 2001:db8::4
*.star IN HTTPS 1 .
*.star IN A 192.0.2.5
*.star IN AAAA 2001:db8::5
; no service, a target outside the zone, and one with a single address
none IN HTTPS 0 .
outside IN HTTPS 1 www.example.net.
single IN HTTPS 1 four
four IN A 192.0.2.6
ZONE
docker run --rm -v "$WORK_DIR/zones:/zones" -w /zones --user root --entrypoint sh "$BIND_IMAGE" -ec '
  dnssec-keygen -q -a ECDSAP256SHA256 -f KSK svc.test >/dev/null
  dnssec-keygen -q -a ECDSAP256SHA256 svc.test >/dev/null
  dnssec-signzone -q -S -O full -o svc.test -f signed svc.test.zone >/dev/null
  grep -h "DNSKEY 257" Ksvc.test.*.key > anchor
  chmod 644 signed anchor'
cp "$WORK_DIR/zones/signed" "$WORK_DIR/served/svc.test.zone"
ANCHOR="$(cat "$WORK_DIR/zones/anchor")"
KEY="$(awk '{ for (i = 7; i <= NF; i++) printf "%s", $i }' <<< "$ANCHOR")"

docker network create --internal "$RUN_ID" >/dev/null
address() {
  docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"
}
start() {
  local name="$1" image="$2"
  shift 2
  docker run -d --name "$RUN_ID-$name" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" \
    "$image" "$@" >/dev/null
}

named_options='directory "/tmp"; pid-file "/tmp/named.pid"; listen-on-v6 { none; }; allow-query { any; };'
cat > "$WORK_DIR/bind-auth.conf" <<CONFIG
options { $named_options recursion no; minimal-responses no; };
zone "svc.test" { type primary; file "/work/served/svc.test.zone"; };
CONFIG
# The resolver gets no additional records from this one, so it has to ask.
sed 's/minimal-responses no/minimal-responses yes/' "$WORK_DIR/bind-auth.conf" > "$WORK_DIR/bind-minimal.conf"
rdns_config() {
  cat <<CONFIG
[server]
mode = "$1"
user = "rdns"
group = "rdns"
pidfile = "/tmp/rdns.pid"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/rdns.sock"
[security]
sandbox = false
allow_recursion = ["0.0.0.0/0"]
CONFIG
}
{
  rdns_config authoritative
  printf '[authoritative]\nsource = "zone-files"\ndirectory = "/work/served"\n'
} > "$WORK_DIR/rdns-auth.toml"
start bind-auth "$BIND_IMAGE" -g -c /work/bind-auth.conf
start bind-minimal "$BIND_IMAGE" -g -c /work/bind-minimal.conf
start rdns-auth "$IMAGE" --config /work/rdns-auth.toml

cat > "$WORK_DIR/bind-resolver.conf" <<CONFIG
options {
  $named_options
  recursion yes; allow-recursion { any; }; dnssec-validation yes; minimal-responses no;
};
trust-anchors { svc.test. static-key 257 3 13 "$KEY"; };
zone "svc.test" { type static-stub; server-addresses { $(address rdns-auth); }; };
CONFIG
cat > "$WORK_DIR/unbound-resolver.conf" <<CONFIG
server:
  username: ""
  chroot: ""
  directory: "/"
  pidfile: ""
  interface: 0.0.0.0@53
  do-ip6: no
  do-daemonize: no
  use-syslog: no
  access-control: 0.0.0.0/0 allow
  module-config: "validator iterator"
  local-zone: "test." nodefault
  trust-anchor: "$ANCHOR"
stub-zone:
  name: "svc.test."
  stub-addr: $(address rdns-auth)
CONFIG
{
  rdns_config resolver
  printf '[resolver]\nforwarders = ["%s"]\ndnssec = true\ndnssec_trust_anchors = ["%s"]\n' \
    "$(address bind-minimal)" "$ANCHOR"
} > "$WORK_DIR/rdns-resolver.toml"
start bind-resolver "$BIND_IMAGE" -g -c /work/bind-resolver.conf
docker run -d --name "$RUN_ID-unbound-resolver" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" \
  --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound-resolver.conf >/dev/null
start rdns-resolver "$IMAGE" --config /work/rdns-resolver.toml

cat > "$WORK_DIR/queries" <<'QUERIES'
svc.test HTTPS
pool.svc.test HTTPS
plain.svc.test HTTPS
cname.svc.test HTTPS
www.svc.test HTTPS
_foo.api.svc.test SVCB
wildtarget.svc.test HTTPS
a.star.svc.test HTTPS
none.svc.test HTTPS
outside.svc.test HTTPS
single.svc.test HTTPS
QUERIES
ask() {
  docker run --rm --network "$RUN_ID" -v "$WORK_DIR:/work:ro" --entrypoint dig "$BIND_IMAGE" \
    @"$(address "$1")" -f /work/queries +tcp +nocookie +time=5 +tries=2 "${@:2}"
}
for name in "${SERVERS[@]}"; do
  ready=0
  for _ in $(seq 1 40); do
    if docker run --rm --network "$RUN_ID" --entrypoint dig "$BIND_IMAGE" \
      @"$(address "$name")" four.svc.test A +short +time=1 +tries=1 2>/dev/null | grep -q 192.0.2.6; then
      ready=1
      break
    fi
    sleep 0.25
  done
  (( ready == 1 )) || { echo "$name does not answer" >&2; exit 1; }
done
for name in "${SERVERS[@]}"; do
  ask "$name" > "$WORK_DIR/$name.plain"
  ask "$name" +dnssec > "$WORK_DIR/$name.signed"
done

python3 -I - "$WORK_DIR" <<'PY'
import re
import sys
from pathlib import Path

work = Path(sys.argv[1])
names = [line.split()[0] for line in (work / "queries").read_text().splitlines()]


def read(server, mode):
    """For each query: status, flags, and the records of each section."""
    found = []
    for text in re.split(r"^;; Got answer:$", (work / f"{server}.{mode}").read_text(), flags=re.M)[1:]:
        sections, current = {}, None
        for line in text.splitlines():
            if title := re.match(r";; (ANSWER|AUTHORITY|ADDITIONAL) SECTION:", line):
                current = sections.setdefault(title[1], [])
            elif not line or line.startswith(";"):
                current = None
            elif current is not None:
                owner, ttl, _, rtype, *data = line.split()
                current.append((owner.lower(), rtype, " ".join(data)))
        status = re.search(r"status: (\w+)", text)[1]
        flags = re.search(r"flags: ([\w ]*);", text)[1].split()
        found.append((status, flags, sections))
    assert len(found) == len(names), f"{server}: {len(found)} answers"
    return found


def section(answer, title):
    # BIND also sends the NS records of the zone, with their address.
    return {x for x in answer[2].get(title, []) if x[0] != "ns.svc.test."}


def kinds(records, *types):
    return {x for x in records if x[1] in types or (x[1] == "RRSIG" and x[2].split()[0] in types)}


DENIAL = ("NSEC", "NSEC3")
for mode in ("plain", "signed"):
    assert not any(section(x, "ADDITIONAL") for x in read("bind-minimal", mode)), mode
compared = 0
for mode in ("plain", "signed"):
    bind, rdns = read("bind-auth", mode), read("rdns-auth", mode)
    through = read("rdns-resolver", mode)
    for name, expected, answer, resolved in zip(names, bind, rdns, through):
        where = f"{name} {mode}"
        assert expected[0] == answer[0] == resolved[0] == "NOERROR", where
        for title in ("ANSWER", "ADDITIONAL"):
            want = section(expected, title)
            for server, got in (("authoritative", answer), ("resolver", resolved)):
                have = section(got, title)
                have -= kinds(have, *DENIAL)
                assert have == want, f"{where} {server} {title}\n only BIND: {want - have}\n only rDNS: {have - want}"
            compared += len(want)
        proofs = section(answer, "ADDITIONAL") & kinds(section(answer, "ADDITIONAL"), *DENIAL)
        if mode == "plain":
            assert not proofs, where
        # The wildcard and the address that does not exist need a proof.
        elif name in ("wildtarget.svc.test", "single.svc.test"):
            assert any(x[1] == "NSEC" for x in proofs) and any(x[1] == "RRSIG" for x in proofs), where
        if mode == "signed" and name == "wildtarget.svc.test":
            assert kinds(section(resolved, "ADDITIONAL"), *DENIAL), where
            assert "ad" in resolved[1], where
print(f"PASS rDNS adds the records that BIND adds: queries={2 * len(names)} records={compared}")

direct = read("bind-auth", "signed")
for server in ("bind-resolver", "unbound-resolver", "rdns-resolver"):
    for name, expected, answer in zip(names, direct, read(server, "signed")):
        assert answer[0] == "NOERROR" and "ad" in answer[1], f"{server} {name}: {answer[:2]}"
        assert section(answer, "ANSWER") == section(expected, "ANSWER"), f"{server} {name}"
print(f"PASS BIND, Unbound and rDNS validate all {len(names)} answers")
PY
echo "PASS rfc9460-server-interop (BIND 9.20.30, Unbound 1.26.2)"
