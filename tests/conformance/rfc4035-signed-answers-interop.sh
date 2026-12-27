#!/usr/bin/env bash
set -Eeuo pipefail

# RFC 4035 section 3.1 and RFC 5155 section 7.2: signed answers with their
# proofs, judged by software that is not rDNS. One zone with wildcards,
# aliases, empty non-terminals and delegations is signed with NSEC, NSEC3 and
# NSEC3 Opt-Out, and served three times:
#   bind    BIND, signed by dnssec-signzone
#   stored  rDNS, with the same signed files
#   online  rDNS, which signs the plain zone itself
# "stored" must answer every question with the records and TTLs of BIND. delv
# and Unbound must judge the answers of all three alike, and as expected, and
# so must rDNS as a validating resolver.
#
# Three more zones, not signed online, are in the middle of a change of their
# denial records (RFC 5155 sections 7.3, 10.4 and 10.5), where a server has to
# choose one chain:
#   both    NSEC and NSEC3 with NSEC3PARAM: NSEC3 is served
#   back    NSEC and NSEC3 without NSEC3PARAM: NSEC is served
#   resalt  two NSEC3 chains and two NSEC3PARAM records: either is served
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb"
RUN_ID="rdns-signed-$$"
RDNS_IMAGE="${RDNS_PREBUILT_IMAGE:-$RUN_ID:local}"
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-signed.XXXXXX")"
ONLINE=(nsec nsec3 optout)
MODES=("${ONLINE[@]}" both back resalt)
NAMES=(bind stored online-nsec online-nsec3 online-optout unbound-bind unbound-stored unbound-online rdns-bind rdns-stored rdns-online)
mkdir "$WORK_DIR/signed" "$WORK_DIR/plain" "$WORK_DIR/out"
chmod 755 "$WORK_DIR" "$WORK_DIR/plain"
chmod 777 "$WORK_DIR/signed"

cleanup() {
  local exit_code=$?
  trap - EXIT
  for name in "${NAMES[@]}"; do
    if (( exit_code != 0 )); then echo "=== $name ===" >&2; docker logs "$RUN_ID-$name" 2>&1 | tail -15 >&2 || true; fi
    docker rm -f "$RUN_ID-$name" >/dev/null 2>&1 || true
  done
  docker network rm "$RUN_ID" >/dev/null 2>&1 || true
  if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker image rm "$RDNS_IMAGE" >/dev/null 2>&1 || true; fi
  rm -rf "$WORK_DIR" 2>/dev/null || true
  exit "$exit_code"
}
trap cleanup EXIT
fail() { echo "$1" >&2; exit 1; }

for mode in "${MODES[@]}"; do
  mkdir "$WORK_DIR/plain/$mode"
  cat > "$WORK_DIR/plain/$mode/$mode.test.zone" <<ZONE
\$ORIGIN $mode.test.
\$TTL 300
@ SOA ns hostmaster 1 3600 900 604800 120
@ NS ns
ns A 192.0.2.53
www A 192.0.2.1
www A 192.0.2.2
alias CNAME www
dead CNAME gone
*.wild A 192.0.2.10
*.near CNAME www
*.lost CNAME gone
*.twice CNAME x.wild
*.away CNAME www.elsewhere.example.
branch.leaf A 192.0.2.30
sub.*.ent A 192.0.2.20
tree DNAME leaf
insecure NS ns.insecure
ns.insecure A 192.0.2.54
only.deep NS ns.insecure
secure NS ns.insecure
secure DS 12345 13 2 $(printf 'ab%.0s' {1..32})
ZONE
  cp "$WORK_DIR/plain/$mode/$mode.test.zone" "$WORK_DIR/signed/"
done
chmod -R a+rX "$WORK_DIR/plain"
docker run --rm --platform linux/amd64 -v "$WORK_DIR/signed:/zones" -w /zones --user root --entrypoint sh "$BIND_IMAGE" -ec '
  # Sign a zone with the given denial records into a file of its own.
  sign() {
    local zone="$1" out="$2"
    shift 2
    dnssec-signzone -q -S -O full "$@" -o "$zone" -f "$out" "$zone.zone" >/dev/null
  }
  for mode in nsec nsec3 optout both back resalt; do
    dnssec-keygen -q -a ECDSAP256SHA256 -f KSK "$mode.test" >/dev/null
    dnssec-keygen -q -a ECDSAP256SHA256 "$mode.test" >/dev/null
    case "$mode" in
      nsec) sign "$mode.test" first ;;
      nsec3) sign "$mode.test" first -3 - -H 0 ;;
      optout) sign "$mode.test" first -3 - -H 0 -A ;;
      both | back) sign "$mode.test" first; sign "$mode.test" second -3 - -H 0 ;;
      resalt) sign "$mode.test" first -3 - -H 0; sign "$mode.test" second -3 aabb -H 0 ;;
    esac
    # Of the second signing only its denial records are added.
    if [ -f second ]; then
      case "$mode" in back) added="NSEC3" ;; *) added="NSEC3(PARAM)?" ;; esac
      grep -E "[[:space:]]IN[[:space:]]+(RRSIG[[:space:]]+)?$added[[:space:]]" second >> first
      rm second
    fi
    mv first "$mode.test.zone"
  done
  rm -f K* dsset-*
  chmod 644 ./*.zone'

{
  echo 'options { directory "/var/cache/bind"; listen-on port 53 { any; }; listen-on-v6 { none; }; recursion no; allow-query { any; }; minimal-responses yes; dnssec-validation no; check-names primary ignore; pid-file "/tmp/named.pid"; };'
  for mode in "${MODES[@]}"; do echo "zone \"$mode.test\" { type primary; file \"/work/signed/$mode.test.zone\"; };"; done
} > "$WORK_DIR/bind.conf"
rdns_config() {
  cat <<CONF
[server]
mode = "authoritative"
pidfile = "/tmp/rdns.pid"
[authoritative]
source = "zone-files"
directory = "$1"
[listeners]
udp = ["0.0.0.0:53"]
tcp = ["0.0.0.0:53"]
[control]
socket = "/tmp/control.sock"
[security]
sandbox = false
rate_limit = 100000
rrl_responses_per_second = 0
CONF
}
rdns_config /work/signed > "$WORK_DIR/stored.toml"
for mode in "${ONLINE[@]}"; do
  denial=nsec3; [[ "$mode" != nsec ]] || denial=nsec
  opt_out=false; [[ "$mode" != optout ]] || opt_out=true
  { rdns_config "/work/plain/$mode"; printf '[authoritative.dnssec]\nenabled = true\nkey_directory = "/tmp/keys"\ndenial = "%s"\nnsec3_opt_out = %s\n' "$denial" "$opt_out"; } > "$WORK_DIR/online-$mode.toml"
done
chmod 644 "$WORK_DIR"/*.conf "$WORK_DIR"/*.toml

if [[ -z "${RDNS_PREBUILT_IMAGE:-}" ]]; then docker build -t "$RDNS_IMAGE" "$ROOT_DIR" >/dev/null; fi
docker network create --internal "$RUN_ID" >/dev/null
address() { docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$RUN_ID-$1"; }
docker run --platform linux/amd64 -d --name "$RUN_ID-bind" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c /work/bind.conf >/dev/null
for name in stored online-nsec online-nsec3 online-optout; do
  docker run -d --name "$RUN_ID-$name" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
    --entrypoint rdns "$RDNS_IMAGE" -c "/work/$name.toml" >/dev/null
done
# The container that serves the zone of a mode.
modes_of() { if [[ "$1" == online ]]; then echo "${ONLINE[@]}"; else echo "${MODES[@]}"; fi; }
server() { case "$1" in online) echo "online-$2" ;; *) echo "$1" ;; esac; }
dig_at() { local name="$1"; shift; docker exec "$RUN_ID-bind" dig "@$(address "$name")" +tries=1 +time=5 "$@" 2>&1 || true; }

# Trust anchors come from the server, as the KSK has no other way out.
for source in bind stored online; do
  echo "trust-anchors {" > "$WORK_DIR/$source.keys"
  for mode in $(modes_of "$source"); do
    name="$(server "$source" "$mode")"
    ksk=""
    for _ in $(seq 1 40); do
      ksk="$(dig_at "$name" +short "$mode.test" DNSKEY | awk '$1 == 257 { key = $4; for (i = 5; i <= NF; i++) key = key $i; print $3, key }')"
      [[ -z "$ksk" ]] || break
      sleep 0.25
    done
    [[ -n "$ksk" ]] || fail "$name did not become ready"
    echo "  \"$mode.test\" static-key 257 3 ${ksk% *} \"${ksk#* }\";" >> "$WORK_DIR/$source.keys"
    echo "$mode.test. DNSKEY 257 3 $ksk" >> "$WORK_DIR/$source.anchors"
    printf 'stub-zone:\n  name: "%s.test."\n  stub-addr: %s\n' "$mode" "$(address "$name")" >> "$WORK_DIR/$source.stubs"
  done
  echo "};" >> "$WORK_DIR/$source.keys"
  {
    printf '[server]\nmode = "resolver"\npidfile = "/tmp/rdns.pid"\n[listeners]\nudp = ["0.0.0.0:53"]\ntcp = ["0.0.0.0:53"]\n[control]\nsocket = "/tmp/control.sock"\n[security]\nsandbox = false\nrate_limit = 100000\nallow_recursion = ["0.0.0.0/0"]\n'
    printf '[resolver]\nforwarders = ["%s:53"]\ndnssec_trust_anchors = [\n' "$(address "$(server "$source" nsec)")"
    sed 's/.*/  "&",/' "$WORK_DIR/$source.anchors"
    echo "]"
    for mode in $(modes_of "$source"); do
      printf '[[resolver.forward_zones]]\nname = "%s.test"\nforwarders = ["%s:53"]\n' "$mode" "$(address "$(server "$source" "$mode")")"
    done
  } > "$WORK_DIR/rdns-$source.toml"
  {
    # Nothing that would answer from the cache in place of the server.
    printf 'server:\n  username: ""\n  chroot: ""\n  directory: "/"\n  pidfile: ""\n  interface: 0.0.0.0@53\n  do-ip6: no\n  do-daemonize: no\n  use-syslog: no\n  access-control: 0.0.0.0/0 allow\n  module-config: "validator iterator"\n  local-zone: "test." nodefault\n  aggressive-nsec: no\n  harden-below-nxdomain: no\n  qname-minimisation: no\n  trust-anchor-file: "/work/%s.anchors"\n' "$source"
    cat "$WORK_DIR/$source.stubs"
  } > "$WORK_DIR/unbound-$source.conf"
  chmod 644 "$WORK_DIR/rdns-$source.toml" "$WORK_DIR/$source.keys" "$WORK_DIR/$source.anchors" "$WORK_DIR/unbound-$source.conf"
  docker run -d --name "$RUN_ID-unbound-$source" --network "$RUN_ID" -v "$WORK_DIR:/work:ro" --user root --entrypoint unbound "$UNBOUND_IMAGE" -d -c "/work/unbound-$source.conf" >/dev/null
  docker run -d --name "$RUN_ID-rdns-$source" --network "$RUN_ID" --user 65534:65534 -v "$WORK_DIR:/work:ro" -e RDNS_LOCK_PATH=/tmp/rdns.lock \
    --entrypoint rdns "$RDNS_IMAGE" -c "/work/rdns-$source.toml" >/dev/null
done
for resolver in {unbound,rdns}-{bind,stored,online}; do
  ready=0
  for _ in $(seq 1 40); do
    if dig_at "$resolver" www.nsec.test A | grep -q 'status: NOERROR'; then ready=1; break; fi
    sleep 0.25
  done
  (( ready == 1 )) || fail "$resolver did not become ready: $(dig_at "$resolver" www.nsec.test A)"
done
echo "source_commit=$(git -C "$ROOT_DIR" rev-parse HEAD)"
echo "bind_version=$(docker exec "$RUN_ID-bind" named -V 2>&1 | head -1)"
echo "unbound_version=$(docker exec "$RUN_ID-unbound-bind" unbound -V 2>&1 | head -1)"

# Owner, type, status, and what a validator says for NSEC and NSEC3, and for
# Opt-Out: a name that an Opt-Out record covers may be an unsigned delegation
# (RFC 5155 section 9.2). A "-" is a question for the servers only. HASH is
# the owner of the NSEC3 record of the zone apex, which does not exist as a
# name (RFC 5155 section 7.2.8).
cat > "$WORK_DIR/cases" <<'CASES'
@ SOA NOERROR secure secure
@ NS NOERROR secure secure
@ DNSKEY NOERROR secure secure
@ MX NOERROR secure secure
@ DS NOERROR - -
www A NOERROR secure secure
WWW TXT NOERROR secure secure
gone A NXDOMAIN secure insecure
gone.www A NXDOMAIN secure insecure
alias A NOERROR secure secure
alias CNAME NOERROR secure secure
alias TXT NOERROR secure secure
dead A NXDOMAIN secure insecure
x.wild A NOERROR secure insecure
x.y.wild A NOERROR secure insecure
x.wild TXT NOERROR secure insecure
*.wild A NOERROR secure secure
*.wild TXT NOERROR secure secure
wild A NOERROR secure secure
x.near A NOERROR secure insecure
x.near CNAME NOERROR secure insecure
x.near TXT NOERROR secure insecure
x.lost A NXDOMAIN secure insecure
x.twice A NOERROR secure insecure
x.twice TXT NOERROR secure insecure
x.away A NOERROR - -
leaf A NOERROR secure secure
gone.leaf A NXDOMAIN secure insecure
ent A NOERROR secure secure
x.ent A NOERROR secure insecure
sub.*.ent A NOERROR secure secure
x.*.ent A NXDOMAIN secure insecure
tree DNAME NOERROR secure secure
branch.tree A NOERROR secure secure
gone.tree A NXDOMAIN secure insecure
insecure DS NOERROR secure insecure
insecure A NOERROR - -
below.insecure A NOERROR - -
secure DS NOERROR secure secure
secure A NOERROR - -
below.secure TXT NOERROR - -
deep A NOERROR secure insecure
gone.deep A NXDOMAIN secure insecure
only.deep DS NOERROR secure insecure
below.only.deep A NOERROR - -
HASH A NXDOMAIN secure insecure
HASH NSEC3 NXDOMAIN secure insecure
x.HASH A NXDOMAIN secure insecure
CASES
python3 -I - "$WORK_DIR" "${MODES[@]}" <<'PY'
import base64, hashlib, sys
from pathlib import Path
work = Path(sys.argv[1])
base32hex = str.maketrans("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567", "0123456789ABCDEFGHIJKLMNOPQRSTUV")
for mode in sys.argv[2:]:
    every, judged = [], []
    apex = b"".join(bytes([len(label)]) + label.encode() for label in (mode, "test", ""))
    apex_hash = base64.b32encode(hashlib.sha1(apex).digest()).decode().translate(base32hex).lower()
    cases = (work / "cases").read_text().replace("HASH", apex_hash)
    (work / f"{mode}.cases").write_text(cases)
    for line in cases.splitlines():
        owner, rtype, *_, verdict = line.split()
        question = f"{'' if owner == '@' else owner + '.'}{mode}.test. {rtype}"
        every.append(question)
        if verdict != "-":
            judged.append(question)
    (work / f"{mode}.every").write_text("\n".join(every) + "\n")
    (work / f"{mode}.judged").write_text("\n".join(judged) + "\n")
PY
chmod 644 "$WORK_DIR"/*.every "$WORK_DIR"/*.judged

show=(+noall +comments +question +answer +authority +dnssec +tries=2 +time=5)
for mode in "${MODES[@]}"; do
  for source in bind stored online; do
    [[ " $(modes_of "$source") " == *" $mode "* ]] || continue
    ip="$(address "$(server "$source" "$mode")")"
    for transport in notcp tcp; do
      docker exec "$RUN_ID-bind" dig "@$ip" "+$transport" +norecurse "${show[@]}" -f "/work/$mode.every" > "$WORK_DIR/out/$mode.$source.$transport" 2>&1 || true
    done
    for resolver in unbound rdns; do
      docker exec "$RUN_ID-bind" dig "@$(address "$resolver-$source")" "${show[@]}" -f "/work/$mode.judged" > "$WORK_DIR/out/$mode.$source.$resolver" 2>&1 || true
    done
    # shellcheck disable=SC2016
    docker exec "$RUN_ID-bind" sh -c 'while read -r owner type; do
        echo "## $owner $type"; delv "@$1" -a "/work/$2.keys" +root="$3.test" "$owner" "$type" </dev/null 2>&1 || true
      done < "/work/$3.judged"' sh "$ip" "$source" "$mode" > "$WORK_DIR/out/$mode.$source.delv" &
  done
  wait
done

python3 -I - "$WORK_DIR" "${MODES[@]}" <<'PY'
import re, sys
from pathlib import Path
work, modes = Path(sys.argv[1]), sys.argv[2:]
cases = {mode: [line.split() for line in (work / f"{mode}.cases").read_text().splitlines()] for mode in modes}
sources = {mode: [source for source in ("bind", "stored", "online") if (work / f"out/{mode}.{source}.tcp").exists()] for mode in modes}
problems = []
# A wildcard that exists only above another name gives NODATA (RFC 4592
# section 4.9). BIND 9.20 gives NXDOMAIN with a proof that no validator takes.
BIND_FAILS = {"x.ent"}

def question(mode, owner, rtype):
    return f"{'' if owner == '@' else owner + '.'}{mode}.test.".lower(), rtype

def dig(path):
    """Question -> (status, AA, AD, records of the answer, of the authority)."""
    replies = {}
    for block in path.read_text().split(";; ->>HEADER<<-")[1:]:
        status = re.search(r"status: (\w+)", block)[1]
        flags = re.search(r";; flags: ([^;]*);", block)[1].split()
        question = re.search(r";; QUESTION SECTION:\n;(\S+)\s+IN\s+(\S+)", block)
        sections = {"ANSWER": [], "AUTHORITY": []}
        current = None
        for line in block.splitlines():
            if match := re.match(r";; (\w+) SECTION", line):
                current = sections.get(match[1])
            elif line.startswith(";;"):
                current = None
            elif current is not None and line and not line.startswith(";"):
                # The case of an owner may be the one of the question.
                owner, _, rest = " ".join(line.split()).partition(" ")
                current.append(f"{owner.lower()} {rest}")
        replies[question[1].lower(), question[2]] = (status, "aa" in flags, "ad" in flags, *map(sorted, sections.values()))
    return replies

def delv(path):
    verdicts = {}
    for block in path.read_text().split("## ")[1:]:
        head, _, text = block.partition("\n")
        owner, rtype = head.split()
        if "fully validated" in text and "unsigned answer" not in text:
            verdict = "secure"
        elif "unsigned answer" in text:
            verdict = "insecure"
        else:
            verdict = text
        verdicts[owner.lower(), rtype] = verdict
    return verdicts

compared = judged = 0
for mode in modes:
    for transport in ("notcp", "tcp"):
        replies = {source: dig(work / f"out/{mode}.{source}.{transport}") for source in sources[mode]}
        for owner, rtype, status, *_ in cases[mode]:
            key = question(mode, owner, rtype)
            given = {source: replies[source].get(key) for source in sources[mode]}
            compared += 1
            if owner in BIND_FAILS:
                del given["bind"]
            for source, reply in given.items():
                if reply is None or reply[0] != status:
                    problems.append(f"{mode} {transport} {key}: expected {status}, {source} gives {reply}")
                elif "bind" in given and reply[1:3] != given["bind"][1:3]:
                    problems.append(f"{mode} {transport} {key}: flags of {source} differ: {reply}")
            # Next to NSEC3PARAM, BIND still sends the NSEC record that it
            # finds at a delegation; in "resalt" either chain is right.
            own_choice = mode == "resalt" or (mode == "both" and not given["stored"][1])
            if "bind" in given and not own_choice and given["stored"] != given["bind"]:
                problems.append(f"{mode} {transport} {key}: records differ\n  BIND {given['bind']}\n  rDNS {given['stored']}")
    for source in sources[mode]:
        resolvers = {name: dig(work / f"out/{mode}.{source}.{file}") for name, file in (("Unbound", "unbound"), ("rDNS", "rdns"))}
        by_delv = delv(work / f"out/{mode}.{source}.delv")
        for owner, rtype, status, plain, opt_out in cases[mode]:
            verdict = opt_out if mode == "optout" else plain
            if verdict == "-" or (source == "bind" and owner in BIND_FAILS):
                continue
            key = question(mode, owner, rtype)
            judged += 1
            for resolver, replies in resolvers.items():
                reply = replies.get(key)
                if reply is None or reply[0] != status or reply[2] != (verdict == "secure"):
                    problems.append(f"{mode} {source} {key}: expected {status} {verdict}, {resolver} gives {reply}")
            # delv calls a denial with Opt-Out records validated too.
            allowed = {verdict} if verdict == "secure" else {"secure", "insecure"}
            if by_delv.get(key) not in allowed:
                problems.append(f"{mode} {source} {key}: expected {verdict}, delv says {by_delv.get(key)}")
if problems:
    print("\n".join(problems), file=sys.stderr)
    sys.exit(f"{len(problems)} problems")
print(f"PASS {compared} answers over UDP and TCP with the records of BIND")
print(f"PASS {judged} answers judged as expected by BIND delv, Unbound and rDNS")
PY
