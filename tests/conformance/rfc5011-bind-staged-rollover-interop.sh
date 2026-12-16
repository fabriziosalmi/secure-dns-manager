#!/usr/bin/env bash
set -Eeuo pipefail

# Exercise RFC 5011 rollover and revocation against staged root DNSKEY RRsets
# generated and served by the pinned independent BIND implementation.
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
BIND_IMAGE="internetsystemsconsortium/bind9@sha256:66092edb53c081fa11b1fa8219e99065b0f497cb38f568ba789702a4c10e2590"
UNBOUND_IMAGE="${RDNS_RFC5011_UNBOUND_IMAGE:-madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb}"
HOST_PLATFORM="linux/$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')"
UNBOUND_VERSION="${RDNS_RFC5011_UNBOUND_VERSION:-1.26.2}"
OLD_ALGORITHM="${RDNS_RFC5011_BIND_OLD_ALGORITHM:-ED25519}"
NEW_ALGORITHM="${RDNS_RFC5011_BIND_NEW_ALGORITHM:-ECDSAP256SHA256}"
SUFFIX="$$"
NETWORK="rdns-rfc5011-staged-$SUFFIX"
UNBOUND_NAME="rdns-rfc5011-unbound-$SUFFIX"
NAMES=("rdns-rfc5011-initial-$SUFFIX" "rdns-rfc5011-promoted-$SUFFIX" "rdns-rfc5011-revoked-$SUFFIX" "rdns-rfc5011-unauth-revoke-$SUFFIX" "rdns-rfc5011-invalid-revoke-$SUFFIX" "rdns-rfc5011-removed-$SUFFIX")
WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/rdns-rfc5011-staged.XXXXXX")"
chmod 0755 "$WORK_DIR"
PORT_LIST="$(python3 - <<'PY'
import socket
sockets=[]
try:
    for _ in range(6):
        s=socket.socket(); s.bind(('127.0.0.1',0)); sockets.append(s)
    for s in sockets: print(s.getsockname()[1])
finally:
    for s in sockets: s.close()
PY
)"
IFS=, read -r PORT0 PORT1 PORT2 PORT3 PORT4 PORT5 <<<"$(tr '\n' ',' <<<"$PORT_LIST" | sed 's/,$//')"
PORTS=("$PORT0" "$PORT1" "$PORT2" "$PORT3" "$PORT4" "$PORT5")

cleanup() {
  local exit_code=$?
  trap - EXIT
  docker logs "$UNBOUND_NAME" >"$WORK_DIR/unbound-logs.txt" 2>&1 || true
  docker rm -f "$UNBOUND_NAME" >/dev/null 2>&1 || true
  for name in "${NAMES[@]}"; do docker rm -f "$name" >/dev/null 2>&1 || true; done
  docker network rm "$NETWORK" >/dev/null 2>&1 || true
  if (( exit_code != 0 )); then
    find "$WORK_DIR" -type f -name '*.private' -delete
    for name in "${NAMES[@]}"; do docker logs "$name" >>"$WORK_DIR/bind-logs.txt" 2>&1 || true; done
    echo "rfc5011_staged_artifacts=$WORK_DIR" >&2
  else
    rm -rf "$WORK_DIR" 2>/dev/null || true
  fi
  exit "$exit_code"
}
trap cleanup EXIT

source_commit="$(git -C "$ROOT_DIR" rev-parse HEAD)"
if [[ -n "$(git -C "$ROOT_DIR" status --porcelain)" ]]; then
  echo "RFC 5011 staged interop requires a clean source tree" >&2
  exit 1
fi
case "$UNBOUND_IMAGE:$UNBOUND_VERSION" in
  'madnuttah/unbound:1.26.1-0@sha256:112a6cb171515457bd37ad43cd033044401f383d720e9c525d2982c9e16af5f3:1.26.1'|\
  'madnuttah/unbound:1.26.2-0@sha256:e122f1fb49f2499d2932cee74bb998c60e6141844485cd54fa3c6ad31ce131cb:1.26.2') ;;
  *) echo "Unbound image and version must match one of the pinned stable profiles" >&2; exit 1 ;;
esac
if [[ "${#PORTS[@]}" != 6 ]] || ! docker image inspect "$BIND_IMAGE" >/dev/null 2>&1; then
  echo "Need six loopback ports and the pinned BIND image: $BIND_IMAGE" >&2
  exit 1
fi
if ! docker image inspect "$UNBOUND_IMAGE" >/dev/null 2>&1; then
  echo "Pinned Unbound image is not available: $UNBOUND_IMAGE" >&2
  exit 1
fi
for algorithm in "$OLD_ALGORITHM" "$NEW_ALGORITHM"; do
  case "$algorithm" in RSASHA256|RSASHA512|ED448|ED25519|ECDSAP256SHA256|ECDSAP384SHA384) ;; *)
    echo "Unsupported staged BIND DNSSEC algorithm: $algorithm" >&2; exit 1 ;;
  esac
done

mkdir -p "$WORK_DIR/keys" "$WORK_DIR/promoted-keys" "$WORK_DIR/revoked-keys" "$WORK_DIR/removed-keys"
cat >"$WORK_DIR/db.root" <<'ZONE'
$ORIGIN .
$TTL 3600
@ IN SOA a.root. hostmaster.root. 2026102901 3600 900 604800 300
@ IN NS a.root.
a.root. IN A 192.0.2.53
ZONE

docker run --platform linux/amd64 --rm -e "OLD_ALGORITHM=$OLD_ALGORITHM" -e "NEW_ALGORITHM=$NEW_ALGORITHM" \
  -v "$WORK_DIR:/work" -w /work --entrypoint /bin/sh "$BIND_IMAGE" -eu -c '
    old=$(dnssec-keygen -q -a "$OLD_ALGORITHM" -n ZONE -f KSK -K /work/keys .)
    new=$(dnssec-keygen -q -a "$NEW_ALGORITHM" -n ZONE -f KSK -K /work/keys .)
    standby=$(dnssec-keygen -q -a "$OLD_ALGORITHM" -n ZONE -f KSK -K /work/keys .)
    dnssec-keygen -q -a "$OLD_ALGORITHM" -n ZONE -K /work/keys . >/dev/null
    dnssec-keygen -q -a "$NEW_ALGORITHM" -n ZONE -K /work/keys . >/dev/null
    printf "%s\n%s\n%s\n" "$old" "$new" "$standby" >/work/key-names.txt
    dnssec-signzone -S -K /work/keys -o . -e +90d -f /work/initial.signed /work/db.root
    dnssec-verify -o . /work/initial.signed

    cp -R /work/keys/. /work/promoted-keys/
    dnssec-signzone -S -Q -K /work/promoted-keys -o . -e +90d -f /work/promoted.signed /work/db.root
    dnssec-verify -o . /work/promoted.signed

    cp -R /work/keys/. /work/revoked-keys/
    cd /work/revoked-keys
    dnssec-revoke -r -f "${old}.key"
    dnssec-signzone -S -Q -K /work/revoked-keys -o . -e +90d -f /work/revoked.signed /work/db.root
    dnssec-verify -o . /work/revoked.signed

    cp -R /work/revoked-keys/. /work/removed-keys/
    revoked=$(grep -l "DNSKEY 385 3 " /work/removed-keys/*.key)
    rm "$revoked" "${revoked%.key}.private"
    dnssec-signzone -S -Q -K /work/removed-keys -o . -e +90d -f /work/removed.signed /work/db.root
    dnssec-verify -o . /work/removed.signed

  ' >"$WORK_DIR/signing.log" 2>&1 || { cat "$WORK_DIR/signing.log" >&2; exit 1; }

python3 - "$WORK_DIR" <<'PY'
import base64
import re
from pathlib import Path
import sys

root = Path(sys.argv[1])
revoked_key = next(
    path for path in (root / 'revoked-keys').glob('K*.key')
    if 'DNSKEY 385 3 ' in path.read_text()
)
fields = revoked_key.read_text().split()
index = fields.index('DNSKEY')
flags, protocol, algorithm = map(int, fields[index + 1:index + 4])
public_key = base64.b64decode(''.join(fields[index + 4:]))
rdata = flags.to_bytes(2, 'big') + bytes((protocol, algorithm)) + public_key
checksum = sum((byte << 8) if offset % 2 == 0 else byte for offset, byte in enumerate(rdata))
checksum += (checksum >> 16) & 0xffff
revoked_tag = checksum & 0xffff
source = (root / 'revoked.signed').read_text().splitlines(keepends=True)
records = []
record = []
depth = 0
for line in source:
    if not record:
        record = [line]
    else:
        record.append(line)
    depth += line.count('(') - line.count(')')
    if depth <= 0:
        records.append(''.join(record))
        record = []
        depth = 0
if record:
    raise SystemExit('unterminated parenthesized DNS master-file record')

removed = []
retained = []
for text in records:
    fields = text.replace('(', ' ').replace(')', ' ').split()
    try:
        index = fields.index('RRSIG')
    except ValueError:
        retained.append(text)
        continue
    if index + 7 < len(fields) and fields[index + 1] == 'DNSKEY':
        try:
            signer_tag = int(fields[index + 7])
        except ValueError:
            signer_tag = None
        if signer_tag == revoked_tag:
            removed.append(text)
            continue
    retained.append(text)
if len(removed) != 1:
    raise SystemExit(f'expected exactly one revoked-key DNSKEY RRSIG ({revoked_tag}), removed {len(removed)}')
(root / 'unauth-revoke.signed').write_text(''.join(retained))
print(f'unauthenticated_revoke_removed_signature_key_tag={revoked_tag}')

valid_text = (root / 'revoked.signed').read_text()
pattern = re.compile(
    rf'(RRSIG\s+DNSKEY\s+\d+\s+\d+\s+\d+\s*\(\s*\d+\s+\d+\s+{revoked_tag}\s+\.\s*)([A-Za-z0-9+/=]+)',
    re.DOTALL,
)
matches = list(pattern.finditer(valid_text))
if len(matches) != 1:
    raise SystemExit(f'expected exactly one multiline revoked-key DNSKEY signature ({revoked_tag}), found {len(matches)}')
def corrupt_signature(match):
    signature = match.group(2)
    replacement = ('A' if signature[0] != 'A' else 'B') + signature[1:]
    return match.group(1) + replacement
invalid_text = pattern.sub(corrupt_signature, valid_text, count=1)
if invalid_text == valid_text:
    raise SystemExit('invalid-signature control did not alter the RRSIG')
(root / 'invalid-revoke.signed').write_text(invalid_text)
print(f'invalid_revoke_corrupted_signature_key_tag={revoked_tag}')
PY

python3 - "$WORK_DIR" <<'PY'
import base64
from pathlib import Path
import sys

root=Path(sys.argv[1])
old_name,new_name,standby_name=(root/'key-names.txt').read_text().splitlines()
def rdata(path):
    fields=path.read_text().split(); at=fields.index('DNSKEY')
    flags,protocol,algorithm=map(int,fields[at+1:at+4])
    key=base64.b64decode(''.join(fields[at+4:]))
    raw=flags.to_bytes(2,'big')+bytes([protocol,algorithm])+key
    return flags,algorithm,raw.hex()
old_flags,old_alg,old=rdata(root/'keys'/f'{old_name}.key')
new_flags,new_alg,new=rdata(root/'keys'/f'{new_name}.key')
standby_flags,standby_alg,standby=rdata(root/'keys'/f'{standby_name}.key')
revoked=[value for path in (root/'revoked-keys').glob('K*.key')
         for flags,alg,value in [rdata(path)]
         if flags==385 and alg==old_alg and value[8:]==old[8:]]
if (old_flags,new_flags,standby_flags)!=(257,257,257) or old_alg not in {8,10,13,14,15,16} or new_alg not in {8,10,13,14,15,16} or old_alg==new_alg or standby_alg!=old_alg or len(revoked)!=1:
    raise SystemExit('expected old/new/standby KSKs using distinct old/new algorithms and a matching REVOKE key')
revoked=revoked[0]
(root/'dnskey-rdata.env').write_text(
    f'RDNS_RFC5011_OLD_KEY_RDATA={old}\n'
    f'RDNS_RFC5011_NEW_KEY_RDATA={new}\n'
    f'RDNS_RFC5011_STANDBY_KEY_RDATA={standby}\n'
    f'RDNS_RFC5011_REVOKED_OLD_KEY_RDATA={revoked}\n')
PY

docker network create --internal "$NETWORK" >/dev/null
for index in 0 1 2 3 4 5; do
  case "$index" in
    0) zone_file=initial.signed ;;
    1) zone_file=promoted.signed ;;
    2) zone_file=revoked.signed ;;
    3) zone_file=unauth-revoke.signed ;;
    4) zone_file=invalid-revoke.signed ;;
    5) zone_file=removed.signed ;;
  esac
  cat >"$WORK_DIR/named-$index.conf" <<CONF
options {
  directory "/var/cache/bind";
  listen-on port 53 { any; };
  listen-on-v6 { none; };
  recursion no;
  allow-query { any; };
  dnssec-validation no;
  pid-file "/tmp/named.pid";
};
zone "." { type master; file "/work/$zone_file"; };
CONF
  docker run --platform linux/amd64 -d --rm --name "${NAMES[$index]}" \
    -p "127.0.0.1:${PORTS[$index]}:53/udp" -p "127.0.0.1:${PORTS[$index]}:53/tcp" \
    -v "$WORK_DIR:/work:ro" "$BIND_IMAGE" -g -c "/work/named-$index.conf" >/dev/null
  docker network connect --alias "rfc5011-auth-$index" "$NETWORK" "${NAMES[$index]}"
done

for index in 0 1 2 3 4 5; do
  ready=0
  for _ in $(seq 1 30); do
    if docker exec "${NAMES[$index]}" /usr/bin/dig @127.0.0.1 . DNSKEY +dnssec +norecurse +time=1 +tries=1 \
        >"$WORK_DIR/dnskey-$index.txt" 2>&1; then ready=1; break; fi
    sleep 1
  done
  if (( ready == 0 )); then cat "$WORK_DIR/dnskey-$index.txt" >&2 || true; exit 1; fi
done

python3 - "$WORK_DIR" <<'PY'
import base64
from pathlib import Path
import sys
root=Path(sys.argv[1])
old_name,new_name,standby_name=(root/'key-names.txt').read_text().splitlines()
def rdata(path):
    fields=path.read_text().split(); i=fields.index('DNSKEY')
    flags,protocol,algorithm=map(int,fields[i+1:i+4])
    public=base64.b64decode(''.join(fields[i+4:]))
    return flags,algorithm,(flags.to_bytes(2,'big')+bytes([protocol,algorithm])+public).hex()
old_flags,old_alg,old=rdata(root/'keys'/f'{old_name}.key')
new_flags,new_alg,new=rdata(root/'keys'/f'{new_name}.key')
standby_flags,standby_alg,standby=rdata(root/'keys'/f'{standby_name}.key')
revoked=[value for path in (root/'revoked-keys').glob('K*.key')
         for flags,alg,value in [rdata(path)]
         if flags==385 and alg==old_alg and value[8:]==old[8:]]
if (old_flags,new_flags,standby_flags)!=(257,257,257) or old_alg not in {8,10,13,14,15,16} or new_alg not in {8,10,13,14,15,16} or old_alg==new_alg or standby_alg!=old_alg or len(revoked)!=1:
    raise SystemExit('expected an old KSK, a distinct-algorithm candidate, a same-algorithm standby KSK, and one matching REVOKE key')
revoked=revoked[0]
def keytag(hex_rdata):
    raw=bytes.fromhex(hex_rdata)
    acc=sum((byte << 8) if i % 2 == 0 else byte for i,byte in enumerate(raw))
    acc += (acc >> 16) & 0xffff
    return acc & 0xffff
def records(path):
    keys=[]; signers=set()
    for line in path.read_text().splitlines():
        fields=line.split()
        if 'DNSKEY' in fields and fields[fields.index('DNSKEY')-1] != 'RRSIG':
            i=fields.index('DNSKEY')
            if i+4 < len(fields):
                try:
                    flags,protocol,algorithm=map(int,fields[i+1:i+4])
                    public=base64.b64decode(''.join(fields[i+4:]),validate=True)
                except Exception: continue
                keys.append((flags,algorithm,(flags.to_bytes(2,'big')+bytes([protocol,algorithm])+public).hex()))
        if 'RRSIG' in fields:
            i=fields.index('RRSIG')
            if i+7 < len(fields) and fields[i+1]=='DNSKEY':
                try: signers.add(int(fields[i+7]))
                except ValueError: continue
    return keys,signers
old_tag,new_tag,revoke_tag=map(keytag,(old,new,revoked))
standby_tag=keytag(standby)
expected=[((old,257),(new,257),(standby,257),{old_tag,new_tag,standby_tag}),
          ((old,257),(new,257),(standby,257),{old_tag,new_tag,standby_tag}),
          ((revoked,385),(new,257),(standby,257),{revoke_tag,new_tag,standby_tag})]
for stage,(a,b,c,required_signers) in zip(range(3),expected):
    keys,signers=records(root/f'dnskey-{stage}.txt')
    observed={(value,flags) for flags,algorithm,value in keys if flags in {257,385}}
    for value,flags in (a,b,c):
        if (value,flags) not in observed:
            raise SystemExit(f'stage {stage}: expected DNSKEY flags={flags}; observed {observed}')
    if not required_signers.issubset(signers):
        raise SystemExit(f'stage {stage}: missing DNSKEY RRSIG key tags {required_signers-signers}; observed {signers}')
    print(f'stage{stage+1}_dnskey_signer_tags='+','.join(map(str,sorted(signers))))
revoked_keys,revoked_signers=records(root/'dnskey-2.txt')
keys,signers=records(root/'dnskey-3.txt')
observed={(value,flags) for flags,algorithm,value in keys if flags in {257,385}}
if not {(revoked,385),(new,257),(standby,257)}.issubset(observed):
    raise SystemExit(f'unauthenticated-REVOKE control must retain the REVOKE DNSKEY and active KSKs: {observed}')
if {(value,flags) for flags,algorithm,value in revoked_keys} != {(value,flags) for flags,algorithm,value in keys}:
    raise SystemExit('unauthenticated-REVOKE control must preserve the DNSKEY RRset byte-for-byte')
if revoked_signers-signers != {revoke_tag} or signers-revoked_signers:
    raise SystemExit(f'unauthenticated-REVOKE control must remove only its own signature: before={revoked_signers}, after={signers}')
if not {new_tag,standby_tag}.issubset(signers):
    raise SystemExit(f'unauthenticated-REVOKE control must retain signatures by active KSKs: {signers}')
print(f'stage4_unauthenticated_revoke_signer_tags='+','.join(map(str,sorted(signers))))
valid_keys,valid_signers=records(root/'dnskey-2.txt')
keys,signers=records(root/'dnskey-4.txt')
observed={(value,flags) for flags,algorithm,value in keys if flags in {257,385}}
if not {(revoked,385),(new,257),(standby,257)}.issubset(observed):
    raise SystemExit(f'invalid-signature control must retain the REVOKE DNSKEY and active KSKs: {observed}')
if {(value,flags) for flags,algorithm,value in valid_keys} != {(value,flags) for flags,algorithm,value in keys}:
    raise SystemExit('invalid-signature control must preserve the DNSKEY RRset byte-for-byte')
if signers != valid_signers or revoke_tag not in signers:
    raise SystemExit(f'invalid-signature control must retain the same signer set including revoked key: {signers}')
print(f'stage5_invalid_revoke_signer_tags='+','.join(map(str,sorted(signers))))
keys,signers=records(root/'dnskey-5.txt')
observed={(value,flags) for flags,algorithm,value in keys if flags in {257,385}}
if not {(new,257),(standby,257)}.issubset(observed) or any(value in {old,revoked} for value,_ in observed):
    raise SystemExit(f'post-removal stage must retain the new and standby SEP keys: {observed}')
if not {new_tag,standby_tag}.issubset(signers):
    raise SystemExit(f'post-removal stage lacks active KSK signatures: {signers}')
print(f'stage6_dnskey_signer_tags='+','.join(map(str,sorted(signers))))
(root/'dnskey-rdata.env').write_text(
    f'RDNS_RFC5011_OLD_KEY_RDATA={old}\n'
    f'RDNS_RFC5011_NEW_KEY_RDATA={new}\n'
    f'RDNS_RFC5011_STANDBY_KEY_RDATA={standby}\n'
    f'RDNS_RFC5011_REVOKED_OLD_KEY_RDATA={revoked}\n')
PY

mkdir -p "$WORK_DIR/unbound-state"
chmod 777 "$WORK_DIR/unbound-state"
python3 - "$WORK_DIR" <<'PY'
import base64, sys, time
from pathlib import Path
root=Path(sys.argv[1])
names=(root/'key-names.txt').read_text().splitlines()
def rr(path):
    fields=path.read_text().split(); i=fields.index('DNSKEY')
    return int(fields[i+1]), int(fields[i+3]), ''.join(fields[i+4:])
old_flags, old_alg, old_public=rr(root/'keys'/f'{names[0]}.key')
new_flags, new_alg, new_public=rr(root/'keys'/f'{names[1]}.key')
if old_flags != 257 or new_flags != 257 or old_alg == new_alg:
    raise SystemExit('Unbound interop requires distinct old/new KSK algorithms')
now=int(time.time())
seed=(f'; autotrust trust anchor file\n;;id: . 1\n;;last_queried: 0\n'
      f';;last_success: {now}\n;;next_probe_time: 0\n;;query_failed: 0\n'
      f';;query_interval: 1\n;;retry_time: 1\n'
      f'. 1 IN DNSKEY {old_flags} 3 {old_alg} {old_public} '
      ';;state=2 [ VALID ] ;;count=0 ;;lastchange=0\n')
(root/'unbound-state'/'root.seed').write_text(seed)
(root/'unbound-state'/'old-public.b64').write_text(old_public)
(root/'unbound-state'/'new-public.b64').write_text(new_public)
PY

unbound_ip=""
write_probe_config() {
  local stage="$1" bind_ip
  bind_ip="$(docker inspect -f "{{(index .NetworkSettings.Networks \"$NETWORK\").IPAddress}}" "${NAMES[$stage]}")"
  cat >"$WORK_DIR/unbound.conf" <<CONF
server:
  interface: 0.0.0.0
  port: 53
  do-ip4: yes
  do-ip6: no
  username: ""
  chroot: ""
  use-syslog: no
  verbosity: 1
  val-log-level: 4
  access-control: 0.0.0.0/0 allow
  auto-trust-anchor-file: /state/root.key
  add-holddown: 1
  del-holddown: 1
  keep-missing: 0
  permit-small-holddown: yes
  edns-buffer-size: 1232
stub-zone:
  name: "."
  stub-addr: $bind_ip@53
  stub-first: no
CONF
}
start_unbound() {
  local stage="$1" seed="${2:-}"
  docker stop -t 10 "$UNBOUND_NAME" >/dev/null 2>&1 || true
  docker rm "$UNBOUND_NAME" >/dev/null 2>&1 || true
  if [[ -n "$seed" ]]; then
    rm -f "$WORK_DIR/unbound-state/root.key"
    cp "$seed" "$WORK_DIR/unbound-state/root.key"
  elif [[ ! -f "$WORK_DIR/unbound-state/root.key" ]]; then
    cp "$WORK_DIR/unbound-state/root.seed" "$WORK_DIR/unbound-state/root.key"
  else
    cp "$WORK_DIR/unbound-state/root.key" "$WORK_DIR/unbound-state/root.key.tmp"
    rm -f "$WORK_DIR/unbound-state/root.key"
    mv "$WORK_DIR/unbound-state/root.key.tmp" "$WORK_DIR/unbound-state/root.key"
  fi
  chmod 666 "$WORK_DIR/unbound-state/root.key"
  python3 - "$WORK_DIR/unbound-state/root.key" <<'PY'
from pathlib import Path
import sys
p=Path(sys.argv[1]); s=p.read_text()
for key,value in [('next_probe_time','0'),('query_interval','1'),('retry_time','1')]:
    import re
    s,n=re.subn(rf'(?m)^;;{key}: .*$', f';;{key}: {value}', s)
    if n != 1: raise SystemExit(f'expected one {key} metadata line, found {n}')
s,n=__import__('re').subn(r'(?m)^;;last_queried: .*$', ';;last_queried: 0', s)
if n != 1: raise SystemExit(f'expected one last_queried metadata line, found {n}')
p.write_text(s)
PY
  write_probe_config "$stage"
  docker run --platform "$HOST_PLATFORM" -d --name "$UNBOUND_NAME" --network "$NETWORK" \
    -v "$WORK_DIR/unbound-state:/state" -v "$WORK_DIR/unbound.conf:/work/unbound.conf:ro" \
    --entrypoint unbound "$UNBOUND_IMAGE" -d -c /work/unbound.conf >/dev/null
  docker run --platform "$HOST_PLATFORM" --rm --network "$NETWORK" \
    -v "$WORK_DIR/unbound-state:/state" -v "$WORK_DIR/unbound.conf:/work/unbound.conf:ro" --entrypoint unbound-checkconf \
    "$UNBOUND_IMAGE" /work/unbound.conf >/dev/null
  unbound_ip="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$UNBOUND_NAME")"
}
query_unbound() {
  local label="$1"
  docker run --platform linux/amd64 --rm --network "$NETWORK" --entrypoint /usr/bin/dig "$BIND_IMAGE" \
    "@$unbound_ip" . DNSKEY +dnssec +time=2 +tries=1 >"$WORK_DIR/unbound-$label.txt" 2>&1 || true
  if ! grep -Eq 'status: NOERROR' "$WORK_DIR/unbound-$label.txt" \
    || ! grep -Eq 'flags:.*[[:space:]]ad([[:space:];]|$)' "$WORK_DIR/unbound-$label.txt"; then
    cat "$WORK_DIR/unbound-$label.txt" >&2
    docker logs "$UNBOUND_NAME" >&2 || true
    return 1
  fi
}
wait_anchor_state() {
  local label="$1" public="$2" expected="$3" timeout="${4:-20}"
  for _ in $(seq 1 "$timeout"); do
    query_unbound "$label" || true
    if python3 - "$WORK_DIR/unbound-state/root.key" "$public" "$expected" <<'PY'
import re, sys
from pathlib import Path
for line in Path(sys.argv[1]).read_text().splitlines():
    if sys.argv[2] in line:
        match=re.search(r';;state=(\d+)', line)
        queried=re.search(r'(?m)^;;last_queried: (\d+)', Path(sys.argv[1]).read_text())
        if match and match.group(1)==sys.argv[3] and queried and int(queried.group(1))>0: raise SystemExit(0)
raise SystemExit(1)
PY
    then return 0; fi
    sleep .25
  done
  echo "Unbound did not observe anchor state=$expected ($label)" >&2
  cat "$WORK_DIR/unbound-state/root.key" >&2
  docker logs "$UNBOUND_NAME" >&2 || true
  return 1
}
wait_new_anchor_state() {
  local expected="$1"
  wait_anchor_state "candidate-$expected" "$(cat "$WORK_DIR/unbound-state/new-public.b64")" "$expected" 30
}
force_next_probe() {
  docker stop -t 10 "$UNBOUND_NAME" >/dev/null
  docker logs "$UNBOUND_NAME" >"$WORK_DIR/unbound-stage-$(date +%s).log" 2>&1 || true
  docker rm "$UNBOUND_NAME" >/dev/null
}

# Unbound is an independent RFC 5011 implementation and DNSSEC validator.
# Accelerated timers are explicitly test-only; the six BIND snapshots remain
# signed and authenticated, while the resolver's state file persists between
# restarts to make the hold-down boundary reproducible in a short local run.
start_unbound 0 "$WORK_DIR/unbound-state/root.seed"
query_unbound candidate-first-sighting
wait_new_anchor_state 1
sleep 2.2
force_next_probe
start_unbound 1
query_unbound candidate-second-sighting
wait_new_anchor_state 2
cp "$WORK_DIR/unbound-state/root.key" "$WORK_DIR/unbound-state/root.promoted"
echo "PASS Unbound $UNBOUND_VERSION authenticated and promoted the cross-algorithm candidate"

for control in 3 4; do
  if (( control == 3 )); then label=unauthenticated; else label=invalid-signature; fi
  start_unbound "$control" "$WORK_DIR/unbound-state/root.promoted"
  query_unbound "$label-first-probe"
  sleep 2.2
  force_next_probe
  start_unbound "$control"
  query_unbound "$label-second-probe"
  # Unbound can mark the old bit-pattern MISSING when the DNSKEY REVOKE bit
  # changes without a valid self-signature. It must retain that old key and
  # must not advance it to REVOKED/REMOVED.
  wait_anchor_state "$label-control" "$(cat "$WORK_DIR/unbound-state/old-public.b64")" 3 8
  cp "$WORK_DIR/unbound-state/root.key" "$WORK_DIR/unbound-state/root.$label"
  echo "PASS Unbound retained the old key as MISSING, not REVOKED, for the $label REVOKE control"
done

start_unbound 2 "$WORK_DIR/unbound-state/root.promoted"
query_unbound authenticated-revoke
wait_anchor_state authenticated-revoke "$(cat "$WORK_DIR/unbound-state/old-public.b64")" 4 12
cp "$WORK_DIR/unbound-state/root.key" "$WORK_DIR/unbound-state/root.revoked"
echo "PASS Unbound accepted the authenticated REVOKE and entered REVOKED"

sleep 2.2
force_next_probe
start_unbound 5
query_unbound removal-hold-down
sleep 2.2
force_next_probe
start_unbound 5
query_unbound removal-confirmation
for _ in $(seq 1 12); do
  if ! grep -Fq "$(cat "$WORK_DIR/unbound-state/old-public.b64")" "$WORK_DIR/unbound-state/root.key"; then break; fi
  sleep .25
done
if grep -Fq "$(cat "$WORK_DIR/unbound-state/old-public.b64")" "$WORK_DIR/unbound-state/root.key"; then
  echo "Unbound retained the revoked anchor beyond the removal hold-down" >&2
  cat "$WORK_DIR/unbound-state/root.key" >&2
  docker logs "$UNBOUND_NAME" >&2 || true
  exit 1
fi
cp "$WORK_DIR/unbound-state/root.key" "$WORK_DIR/unbound-state/root.removed"
echo "PASS Unbound removed the authenticated revoked anchor after the removal hold-down"

echo "source_commit=$source_commit"
echo "working_tree_dirty=0"
echo "bind_image=$BIND_IMAGE"
echo "bind_version=$(docker run --platform linux/amd64 --rm --entrypoint named "$BIND_IMAGE" -V 2>&1 | head -1)"
echo "unbound_version=$UNBOUND_VERSION"
echo "rollover_profile=$OLD_ALGORITHM->$NEW_ALGORITHM"

# shellcheck disable=SC1090
source "$WORK_DIR/dnskey-rdata.env"
RDNS_RFC5011_INITIAL_ADDR="127.0.0.1:${PORTS[0]}" \
RDNS_RFC5011_PROMOTED_ADDR="127.0.0.1:${PORTS[1]}" \
RDNS_RFC5011_REVOKED_ADDR="127.0.0.1:${PORTS[2]}" \
RDNS_RFC5011_UNAUTH_REVOKE_ADDR="127.0.0.1:${PORTS[3]}" \
RDNS_RFC5011_INVALID_REVOKE_ADDR="127.0.0.1:${PORTS[4]}" \
RDNS_RFC5011_REMOVED_ADDR="127.0.0.1:${PORTS[5]}" \
RDNS_RFC5011_OLD_KEY_RDATA="$RDNS_RFC5011_OLD_KEY_RDATA" \
RDNS_RFC5011_NEW_KEY_RDATA="$RDNS_RFC5011_NEW_KEY_RDATA" \
RDNS_RFC5011_STANDBY_KEY_RDATA="$RDNS_RFC5011_STANDBY_KEY_RDATA" \
RDNS_RFC5011_REVOKED_OLD_KEY_RDATA="$RDNS_RFC5011_REVOKED_OLD_KEY_RDATA" \
  cargo test --locked --manifest-path "$ROOT_DIR/Cargo.toml" --all-features --bin rdns \
    resolver::recursive::tests::bind_staged_root_rollover_promotes_and_revokes_persistently \
    -- --ignored --exact --nocapture --test-threads=1

echo "PASS: staged BIND rollover, hold-down promotion, new-key signing and revocation passed through the production refresh path"
