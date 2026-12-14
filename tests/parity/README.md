# Management-surface parity test

`run.sh` creates an isolated Docker Compose project containing a fresh
PostgreSQL database, the current rDNS build, and the production UI container.
It generates a temporary API token, uses dynamically allocated loopback ports,
and removes its containers, image tags, network, and database volume on exit.
It does not read the repository `.env` or connect to an existing rDNS stack.

## Requirements

- Docker Engine or OrbStack with Compose v2
- Rust toolchain declared by the repository and Python 3
- Node.js and the UI npm dependencies (`cd ui && npm ci`)
- Playwright Chromium (`cd ui && npx playwright install chromium`)
- BIND utilities (`dig`), used as an independent DNS client for each advertised RR type

## Run

From the repository root:

```sh
tests/parity/run.sh
```

The test reuses one randomly named zone across the four surfaces in one
database. Each surface exercises zone and record create/read/update/delete;
the UI also checks authentication, SOA serial advancement, active state, and
destructive confirmations. Writes are read back through another surface or
directly from REST. The same invalid out-of-zone record is rejected by REST,
CLI, MCP, and UI.

The same isolated run publishes an ephemeral authoritative UDP port and checks
catalog behavior through real DNS packets. It disables the fixture database's
change triggers to measure recovery from a missed notification, terminates the
PostgreSQL `LISTEN` backend to verify listener reconnection, and writes malformed
zone data to verify that failed loading preserves the last known-good wire
answer. It then repairs the row and checks that periodic reconciliation serves
the repaired value. The missed-notification and repair observations each have
a nine-second test bound around the configured five-second reconciliation
cadence. These are local measurements for that run, not a production SLA.

The full run also invokes [`../conformance/negative_soa_ttl_wire.py`](../conformance/negative_soa_ttl_wire.py)
against that same disposable instance. Its zone deliberately uses SOA TTL 3600
and SOA.MINIMUM 300; authoritative NXDOMAIN and NODATA must carry exactly one
authority SOA with TTL 300 over UDP, NODATA is checked again over TCP, and a
positive apex SOA query must retain TTL 3600. The test waits for the committed
SOA serial to appear on the wire before making the TTL assertions.

The per-type matrix covers all 43 record types advertised by the UI. For each
type, every management surface independently creates, reads through the other
surfaces, updates, deactivates, and deletes a record. UI-created records are also
queried from the authoritative server and compared against exact expected RDATA
bytes (expanding legal DNS name compression before comparison). The matrix covers A,
AAAA, NS, CNAME, PTR, MX, TXT, SRV, CAA, DS, DNSKEY, RRSIG, NSEC, NSEC3, SVCB,
HTTPS, NSEC3PARAM, HINFO, DNAME, NAPTR, CERT, SSHFP, TLSA, SMIMEA, CDS, CDNSKEY,
OPENPGPKEY, ZONEMD, URI, AFSDB, RP, X25, ISDN, RT, LOC, CSYNC, WKS, MD, MF,
MB, MG, MR, and MINFO. Additional processing is checked on the authoritative wire for NS, MX, and SRV
(A and AAAA, per RFCs 1035/3596) and RT (A, X25, and ISDN, explicitly excluding
AAAA). DS, DNSKEY, and RRSIG are additionally checked after
restarting the rDNS container, proving persistence from PostgreSQL and authoritative
serving after restart.

For each of those 43 authoritative responses, the runner also queries the
same owner and type with BIND `dig`, requiring an authoritative `NOERROR` answer
whose decoded RR type matches the requested type. It falls back to `TYPE####`
queries when an older `dig` does not recognize a newer mnemonic. The raw-RDATA
assertion remains independent and checks the exact expected bytes.

The same runner then creates a fresh PostgreSQL custom-format backup, writes and
verifies its SHA-256 sidecar, checks that API and database credentials are absent
from the dump, restores it into a separately initialized disposable PostgreSQL
container, and starts the exact rDNS image against that restored database. The
restore gate compares the A, apex NS, DS-at-delegation, DNSKEY, and RRSIG rows,
then verifies them through authenticated REST and authoritative UDP (DS is queried
at the child delegation; DNSKEY and its covering RRSIG are queried at the apex).
The persistence matrix checks byte-exact DS, DNSKEY, and RRSIG wire RDATA carrying
each implemented algorithm number (5, 7, 8, 10, 13, 14, 15, and 16) after restore
into a fresh database and startup of a new rDNS process. These RDATA fixtures are
intentionally synthetic and verify storage/encoding, not cryptographic signature
validity; independent signer and validator interoperability is covered by the
DNSSEC conformance runners. See
[`../../docs/backup-restore.md`](../../docs/backup-restore.md) for the operator
procedure and consistency boundary.

For a faster isolated run of only the backup/restore and shutdown checks, use
`RDNS_PARITY_BACKUP_ONLY=1 tests/parity/run.sh`. The default command always runs
the full UI/API/CLI/MCP matrix before the recovery gate.

For an isolated run of the RFC 2308 negative SOA TTL wire gate, use
`RDNS_PARITY_AUTH002_ONLY=1 tests/parity/run.sh`. It still builds and starts a
fresh disposable PostgreSQL/rDNS stack, executes the authenticated API setup
and UDP/TCP wire assertions, then removes the stack without running the larger
management matrix.

The recovery gate also starts rDNS against an intentionally conflicting schema.
It requires startup to fail, the failed SQLx migration to remain unrecorded, and
an earlier index created in that migration transaction to be absent afterward.

After the CRUD and DNS checks, the runner sends a malformed DNS query over TCP
and verifies the server responds. It keeps that accepted connection open while
sending SIGTERM to the container, closes the client, and waits for process exit.
The check requires the graceful-shutdown log, rejects deadline fallback, and
enforces an 11.5-second upper bound. The Compose service allows 12 seconds for
Docker to observe the server's 10-second drain deadline. Its measured duration
is printed as one local observation, not an SLA.

The runner keeps credentials in a mode-0600 temporary env file, never prints
them, and cleans up the test database even when a browser assertion fails. It
prints only per-step pass/fail results. `ui/package.json` also exposes the
browser script as `npm run test:parity`; that command expects the isolated
stack variables supplied by `tests/parity/run.sh`.

## Recorded run

The all-record matrix passed on clean source commit
`818e5262fcffbdf40d1f05972f0d8d64409fb686` on 2026-10-27. The combined full
management, resource-boundary, and PostgreSQL recovery gates passed on clean
source commit `f6047501deab8bc2095386765bb6148e1e60f41e`. In that isolated
OrbStack run, the simultaneous-writer check accepted exactly one revision and
returned 412 for the stale writer; 512 TCP clients each received an authoritative
answer, client 513 was rejected, and a fresh post-release client received an
answer. Missed-notification recovery reached DNS in 718 ms, listener reconnect
in 456 ms, repaired data in 4,208 ms, and graceful TCP shutdown completed in
0.175 s. Backup restore passed into a fresh PostgreSQL container, and the restored
application served its fixture via authenticated REST and authoritative UDP. The
injected SQLx migration failure aborted startup and rolled back prior DDL. These
are single-run observations, not production service-level objectives.

The full parity and recovery runner passed again on clean commit
`968949f36c4dee249e368523b187b4ebab017021` (2026-10-28). This run verifies
authenticated UI/API/CLI/MCP zone and record operations, all 29 advertised
record types with exact authoritative RDATA bytes, DS/DNSKEY/RRSIG persistence
after server restart, CNAME and TTL DNSSEC exceptions, concurrent stale-ETag
writes, PostgreSQL recovery and backup/restore, TCP admission at 512/513,
listener recovery, migration rollback, and graceful shutdown. The isolated
run observed notification recovery in 1,547 ms, listener reconnect in 370 ms,
repaired-zone visibility in 4,537 ms, and graceful shutdown in 0.134 s; these
are single-run observations, not service-level objectives. The run used a
fresh PostgreSQL volume and cleaned its temporary containers, image tags,
network, and volume. Full resolver-operation and DNSSEC lifecycle parity
remain outside the coverage of this matrix.


The full runner passed on clean commit
`efd889448a6dd277561fd15043972801a02c651f` (2026-10-28), including the
BIND `dig` checks for each of the 29 advertised record types. Every query's
Question section had to contain the requested QTYPE (or its `TYPE####` code),
and the response had to be authoritative `NOERROR` with a matching answer type.
The raw-response parser independently compared exact expected RDATA bytes. This
run observed notification recovery in 1,239 ms, listener reconnect in 392 ms,
repaired-zone visibility in 4,529 ms, and graceful shutdown in 0.160 s. These
are single-run observations, not service-level objectives.
