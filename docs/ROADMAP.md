# Engineering roadmap

This page holds the current plan only. Per-requirement state lives in
[`spec/requirements.toml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/requirements.toml) and is checked by
`scripts/requirements_gate.py`. RFC-level status lives in
[`RFC_COMPLIANCE.md`](RFC_COMPLIANCE.md). The dated evidence diaries that
used to fill this page, `RFC_COMPLIANCE.md` and `P0_A_TRACEABILITY.md` are
in git history at commit `a799252`.

## How completion is measured

A requirement is complete only in the SPECS.md §13.3 state **Verified**:
passing evidence for the exact candidate commit. The ledger enforces this:

```sh
python3 scripts/requirements_gate.py check    # ledger matches SPECS.md, named tests exist
python3 scripts/requirements_gate.py run      # runs named tests, writes target/requirements-evidence/<commit>/
python3 scripts/requirements_gate.py run --harness api      # also the API over HTTP against PostgreSQL (Docker)
python3 scripts/requirements_gate.py run --harness parity   # also the Docker parity suite (minutes)
python3 scripts/requirements_gate.py status   # per-layer counts (table below)
```

A requirement moves to `verified` in the same change that adds the tests
proving all of it. A passing test that covers part of a requirement is
regression evidence; the requirement stays `implemented-unverified` and its
`gaps` field says what is missing.

## Status by layer

Ledger state when this page was last edited:

| Layer | Total | verified | implemented-unverified | planned | proposed | waived | rejected | unassessed | With evidence |
|---|---|---|---|---|---|---|---|---|---|
| Architecture | 8 | 4 | 4 | 0 | 0 | 0 | 0 | 0 | 5 |
| L1 Wire and records | 18 | 10 | 8 | 0 | 0 | 0 | 0 | 0 | 14 |
| L2 Authoritative | 11 | 6 | 5 | 0 | 0 | 0 | 0 | 0 | 8 |
| L3 Resolver and policy | 13 | 11 | 2 | 0 | 0 | 0 | 0 | 0 | 12 |
| L4 Management surfaces | 54 | 42 | 7 | 5 | 0 | 0 | 0 | 0 | 46 |
| Security | 14 | 13 | 0 | 1 | 0 | 0 | 0 | 0 | 13 |
| Operations | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Performance | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Release and process | 11 | 8 | 2 | 1 | 0 | 0 | 0 | 0 | 8 |
| **All** | **141** | **106** | **28** | **7** | **0** | **0** | **0** | **0** | **118** |

Rerun `status` for the current numbers; this table is not updated by hand.

## Measured test coverage

`cargo llvm-cov --all-features --locked` on commit `06b77ea` (2026-11-05):
84.6% of lines (39,000 of 46,124). Rust tests only; the shell, PostgreSQL
parity and interoperability harnesses are not included.

| Module | Lines covered |
|---|---|
| listener | 95.3% |
| protocol | 94.7% |
| dnssec | 92.1% |
| auth | 88.3% (`auth/database.rs` 48.4%) |
| cache | 88.1% |
| resolver | 85.8% (`resolver/recursive.rs` 82.6%, 1,844 lines uncovered) |
| rpz | 84.8% |
| security | 80.9% |
| control | 70.2% |
| config | 50.2% |
| api | 42.8% (`api/zones.rs` 0%, `api/records.rs` 1.5%, `api/imports.rs` 28.9%) |
| bin (`rdns-admin`, `rdns-control`) | 33.1% |
| server | 17.5% |

## Release gates

| Gate | Scope | Ledger families |
|---|---|---|
| P0-A DNS protocol correctness | Authoritative, recursive, DNSSEC, EDNS, TCP/TLS, advertised record paths | SYS, ARCH, AUTH, REC, WIRE, RR (49) |
| P0-B Supported-operation parity | Zone, record, DNSSEC, resolver and security operations across REST, CLI, MCP and UI | MGMT, API, CLI, MCP, IO, UI, DIAG |
| P0-C Security and data integrity | Authentication, bounded resources, atomic publication, concurrency, shutdown, migration, backup/restore | SEC, OPS |
| P0-D Release evidence and claims | Exact-source release gates and reproducible performance per build hash | VER, VAL, CHG, PERF |

All four gates are open: each still has requirements that are not `verified`.

## Next work, in order

Every requirement now has a state from source inspection; the `gaps` field of
each ledger entry says what blocks verification.

1. **Open decisions.**
   - POL-002: when an RPZ zone file fails to load at startup the server
     logs it and starts without that zone. Fail-open versus fail-closed
     must become explicit configuration.
   - SPECS.md has no requirement for RFC 5452 response matching (source
     address and port, ID, question). The iterator now enforces it; a
     requirement would let the ledger track it.
2. **L4 management.** `tests/api_http.rs` drives the real rdns process over
   HTTP against a disposable PostgreSQL (`tests/api/run.sh`, CI job `api`);
   SEC-002, SEC-006 and MGMT-024 (conditional writes; no surface retries a
   write, see the Retries section of docs/api.md) are verified with it.
   IO-003 (atomic import) was reopened by the November 2026 audit: an
   active and an inactive copy of one record break re-import and replace
   (issue #53). MGMT-029 (idempotency keys) is
   planned for when an unattended client or agent needs automatic write
   retries. API-002 (keyset pagination with revision-bound record
   cursors) was reopened by the same audit: a record cursor carrying a
   large RDATA exceeds the cursor size limit and stalls the listing
   (issue #52). MGMT-005 and UI-011
   (inactive draft on every surface; UI onboarding to an apex NS and
   activation, checked in a browser against the real server by the parity
   harness) are verified. MGMT-001 (capabilities on every surface, shown
   on the status page) and SEC-001 (health splits process from database
   readiness, checked in a browser during a PostgreSQL outage) are
   verified. MGMT-002 lacks listener readiness in the health API. REC-009
   is verified: a restricted ACL is enforced on the UDP, TCP and DoT
   listeners.
   The UI tables now read filtered cursor pages from the server and no
   longer sort or filter client-side; list order is bytewise whatever the
   database collation. UI-008 (a versioned demo fixture covering the whole
   record catalog, validated by the API's own rules and never sent to the
   server) is verified. Lists now sort on the server by a fixed set of keys in both directions,
   with the cursor bound to the sort, on REST, CLI, MCP and the UI. UI-007
   is verified, including the import preview table (SPECS revision 5
   requires a class filter only when more than one class can be stored).
   Every MCP tool now enforces its input schema. Next: an MCP list filter
   check against the real server (MGMT-023).
3. **Close requirements.** SEC-012 and SEC-014 are verified. Next:
   - SEC-013 needs a test that a timed-out TLS handshake releases the
     shared stream budget, and a process-level test of the 768-connection
     ceiling across TCP and DoT listeners; the DoT part needs a test
     certificate generator (no such dev-dependency yet).
   - AUTH-003 and AUTH-010 are verified with cargo tests plus parity
     harness checks.
4. **Link more harness evidence.** The gate runs the parity suite and
   checks named `PASS` lines (AUTH-003 and AUTH-010 use it). The
   conformance scripts under `tests/conformance/` are not yet gate suites;
   each needs a stable command, pinned images, and `PASS` lines.
5. **Planned requirements (29).**
   - Audit trail: OPS-005, SEC-007, SEC-010, MGMT-019.
   - Jobs and settings: MGMT-015, MGMT-027, MGMT-018, MGMT-028, SEC-011.
   - Diagnostics and cache: DIAG-001, DIAG-002, MGMT-020.
   - API contract: MGMT-021 (OpenAPI for every operation), MGMT-023,
     API-002 (pagination, filtering, unknown-field rejection).
   - Import and UI: IO-006 (loss reporting), UI-008 (versioned demo
     fixtures covering every record form).
   - Observability: OPS-001 (query metrics), OPS-003 (per-zone load state).
   - RPZ policy: POL-001, POL-002.
   - Performance gate: PERF-004 (dedicated runner), PERF-005 (variance and
     thresholds), PERF-006 (per-candidate benchmark manifest).
   - Process: SEC-009 (break test per security check), VER-006 (waivers),
     VAL-001 (product-owner walkthrough), CHG-001, CHG-002.

## Open decisions

SPECS.md §15 lists TBD-001 to TBD-009 (deployment profiles, RPO/RTO,
propagation bound, performance targets, master-file grammar, IDNA policy,
authorization model and more). They block a production profile, not local
development, and need an owner decision before the related requirements
can be verified.
