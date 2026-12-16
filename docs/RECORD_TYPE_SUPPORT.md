# Managed record-type support inventory

**Source inspection:** commit `b465f53d69a07f6dc2d57bd82adc447144d914be` plus the current UI type-code fix
**Date:** 2026-10-27  
**Purpose:** inventory advertised managed record editors and currently recorded cross-surface evidence. The registry source is pinned separately; this file is not an RFC-conformance claim.

## Reading this inventory

- **UI editor** means the type is present in `ui/src/lib/recordTypes.ts`; it does not prove the server will accept every input or that storage and serving work for every value.
- **API path** means the server has a mnemonic mapping and RDATA parser/validator path in `src/auth/database.rs` and `src/api/validation.rs`. Source presence alone is not end-to-end verification.
- **Parity evidence** is from the isolated `tests/parity/run.sh` matrix. The latest run verifies create/read/update/deactivate/delete through authenticated UI, REST, CLI, and MCP, plus authoritative DNS wire output for all 43 UI-advertised types. This is interface and persistence parity for the tested fixtures, not complete DNS protocol or RFC conformance.
- The checked-in API accepts managed class IN. SOA uses zone settings and is not an ordinary record editor. Numeric RFC 3597 `TYPE####` data has a generic path. RFC 6895 data ranges and private-use codes are accepted; query/meta and reserved ranges are rejected. The pinned snapshot classifies each listed assignment and unassigned range, but classification does not imply a typed codec or product support.

## UI-advertised managed types

| Type | IANA code | UI editor | API/parser source path | Recorded parity evidence |
|---|---:|---|---|---|
| A | 1 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| AAAA | 28 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| NS | 2 | Yes | Yes | Apex UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| CNAME | 5 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| PTR | 12 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| MX | 15 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| AFSDB | 18 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; exact authoritative wire; in-zone A additional processing |
| X25 | 19 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; RFC 1183 decimal-address validation; exact authoritative wire |
| ISDN | 20 | Yes | Yes | Authenticated UI/REST/CLI/MCP CRUD; RFC 1183 IA5 address and optional hexadecimal subaddress; exact authoritative wire; RT additional processing |
| RT | 21 | Yes | Yes | Authenticated UI/REST/CLI/MCP CRUD; RFC 1183 preference/intermediate-host wire; legacy compressed decode; in-zone A/X25/ISDN additional processing |
| TXT | 16 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| SRV | 33 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| CAA | 257 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete; enforces RFC 8659 §4.1 flags/tag and §4.2/§4.3 `issue`/`issuewild`/`iodef` property-value validation |
| DS | 43 | Yes | Yes | UI create, REST/CLI/MCP read, process restart, authoritative wire, UI delete |
| DNSKEY | 48 | Yes | Yes | UI create, REST/CLI/MCP read, process restart, authoritative wire, UI delete |
| RRSIG | 46 | Yes | Yes | UI create, REST/CLI/MCP read, process restart, authoritative wire, UI delete |
| NSEC | 47 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| NSEC3 | 50 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| SVCB | 64 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete; RFC 9460 interop remains open |
| HTTPS | 65 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete; RFC 9460 interop remains open |
| NSEC3PARAM | 51 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| HINFO | 13 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| DNAME | 39 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire at the owner, UI delete. A name below the owner is answered per RFC 6672 §3.2 step C: the DNAME, a CNAME synthesized with the DNAME TTL, then the lookup restarted at the substituted name inside the same zone (shared hop and loop bounds with the CNAME chase); an overlong substitution is YXDOMAIN (§2.2); with DO=1 the DNAME's stored RRSIG is added and the synthesized CNAME is unsigned. Engine tests `auth::dname_tests::*` compare the answer sections byte for byte; parity line `AUTH-001 DNAME substitution on the wire`. The API (409 `dname_conflict`), the import check (400), and the zone-file loader refuse data below a DNAME owner and a second DNAME at one owner (§2.4), DNAME beside a non-apex NS (§2.3), and wildcard DNAME owners (§3.3); a CNAME beside a DNAME is `cname_conflict`. |
| NAPTR | 35 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| CERT | 37 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| SSHFP | 44 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| TLSA | 52 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| SMIMEA | 53 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| CDS | 59 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| CDNSKEY | 60 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| OPENPGPKEY | 61 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete; parser checks Base64 but not OpenPGP packet semantics |
| ZONEMD | 63 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete; digest is stored/served, not calculated or verified |
| URI | 256 | Yes | Yes | UI create, REST/CLI/MCP read, authoritative wire, UI delete |
| RP | 17 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; exact authoritative wire and BIND `dig` |
| LOC | 29 | Yes | Yes | UI/REST/CLI/MCP create, read, update, deactivate, delete; exact RFC 1876 RDATA and BIND `dig` |
| CSYNC | 62 | Yes | Yes | UI/REST/CLI/MCP create, read, update, deactivate, delete; exact RFC 7477 example RDATA and BIND `dig`; no parental-agent synchronization workflow |
| WKS | 11 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MD | 3 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MF | 4 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MB | 7 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MG | 8 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MR | 9 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
| MINFO | 14 | Yes | Yes | Authenticated UI/REST/CLI/MCP create, read, update, deactivate, delete; authoritative wire parity |
## Additional management behavior

| Capability | Observed state |
|---|---|
| SOA | Managed through zone create/update fields; omitted from ordinary record CRUD. |
| Class | API accepts IN only for managed zones. CH and HS parsing in the protocol model does not imply managed-zone support. |
| Numeric type codes | RFC 3597 generic RDATA is accepted for RFC 6895 data-type ranges 1-127 and 256-61439, plus private-use 65280-65534 by explicit local policy. Codes 0 and OPT/41, QTYPE/meta range 128-255, reserved range 61440-65279, and code 65535 are rejected. The pinned checker classifies every IANA row by code-space role and separately by lifecycle flags, validating sentinels for obsolete, deprecated, experimental, temporary, and not-recommended assignments. Obsolete, deprecated, experimental, and temporary assignments inside the data ranges remain eligible for opaque RFC 3597 storage/serving; this does not claim typed RDATA semantics. SPF (TYPE 99) is marked not recommended for SPF version 1 by RFC 7208, while its generic DNS data-type status remains distinct. |
| Import/export | Implemented and verified across REST, CLI, MCP, and UI (atomic preview/apply, sync and async jobs, RFC 1035 zonefile and JSON formats, zero-loss canonicalization reporting). |
| IANA inventory | Pinned XML snapshot and deterministic offline generator/checker are present. The checker verifies snapshot hash/date, normalized registry output, code-space category and lifecycle sentinels, and that each UI-advertised mnemonic and numeric code maps across UI, API/PostgreSQL, Rust wire maps, master-file parser, CLI, and MCP paths. It does not auto-enable types. |

The pinned RR TYPE registry contains 110 entries as of 2026-10-16. It includes temporary assignments `DELEGPARAM` (54) and `DELEG` (61440), neither of which is advertised by the UI. `DELEGPARAM` lies in a data-type range and can be stored/served as opaque RFC 3597 data; `DELEG` lies in the future-reserved range and is rejected by zone-data policy even while its IANA assignment is temporary. The checker keeps code-space category separate from lifecycle; independent semantics and interoperability remain outside this inventory.

## Current verification addendum (2026-10-28)

This addendum supersedes the 2026-10-27 source snapshot above. The UI advertises 43 managed types. The offline IANA checker verifies all 43 mnemonic/numeric mappings across UI, API/PostgreSQL, Rust wire maps, master-file parser, CLI, and MCP; this exposed and now guards the legacy DNSSEC type-bitmap codes for WKS, MD, MF, MB, MG, MR, and MINFO. The isolated `tests/parity/run.sh` run on 2026-10-28 passed create/read/update/deactivate/delete for all 43 types through authenticated UI, REST, CLI, and MCP, with authoritative wire verification. It also passed cross-surface SOA updates, optimistic concurrency, restart persistence for DNSSEC records, backup/restore into fresh PostgreSQL, migration rollback, resource limits, and graceful TCP shutdown. Specific RFC 1183/1876/7477 vectors and additional-section behavior are recorded in the rows above. CSYNC management/serving does not implement the parental-agent synchronization procedure. This parity gate does not establish full RFC 1183/1876/7477 or DNS/DNSSEC conformance; P0-A and P0-B remain open. See the RFC ledger and roadmap for remaining scope.

## Required next work

1. Continue the open RFC/DNSSEC gates in `docs/RFC_COMPLIANCE.md` and `docs/ROADMAP.md`, keeping each result tied to a clean tested commit and exact fixture/profile.
2. Close remaining semantic and interoperability gaps per record type; CRUD and wire parity alone do not establish the RR's full RFC behavior.
3. Keep the IANA snapshot and generated registry facts pinned; review source/hash/date and compatibility impact before updating them.

The source is the official [IANA DNS Parameters registry](https://www.iana.org/assignments/dns-parameters), last updated 2026-10-16 and retrieved 2026-10-27. `spec/iana/manifest.json` records the source URI, dates, and XML SHA-256. Run `python3 scripts/check_iana_dns_types.py` offline to detect stale generated registry data or a UI/API/IANA name/code mismatch. Updating the source requires reviewing the XML, manifest hash/date, generated diff, and compatibility impact before accepting the change.
