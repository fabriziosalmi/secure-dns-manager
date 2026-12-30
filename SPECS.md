# rDNS System Requirements Specification

**Document ID:** RDNS-SRS-001\
**Revision:** 6\
**Status:** proposed product baseline; requirements are not implementation claims\
**Normative terms:** MUST and MUST NOT are requirements. SHOULD and SHOULD NOT are recommendations. MAY is optional.\
**System:** rDNS recursive resolver, authoritative server, management API, CLI, MCP adapter, and web UI.

This specification defines what rDNS is intended to become and how completion is proven. The implementation status is maintained separately: per requirement in [`spec/requirements.toml`](spec/requirements.toml), checked by `scripts/requirements_gate.py`, and per RFC in [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md). A requirement is not satisfied because code or documentation uses the relevant protocol name: it needs a passing verification artifact tied to the tested commit.

### Revision history

| Revision | State | Change |
|---|---|---|
| 1 | Superseded | Broad product target; lacked requirement IDs, explicit release boundaries, and enough testable acceptance criteria. |
| 2 | Superseded | Adds traceable requirement IDs, B0–B3 gates, explicit operation catalog, DNSSEC CNAME exception, corrected SPF treatment, code delta, and unresolved decision register. |
| 3 | Superseded | No requirement changes. §14 no longer embeds a dated implementation snapshot; implementation state moves to the requirement ledger `spec/requirements.toml`. |
| 4 | Superseded | Adds MGMT-029 (idempotency keys for writes). Rationale: MGMT-024 allows write retries only for idempotent or key-protected operations; today every write is conditional and no surface retries writes, so a lost response leaves the client unable to tell whether its own write was applied. Driver: unattended clients and agents that retry on their own. Affected IDs: MGMT-024, MGMT-029. Compatibility: additive, the header is optional for existing clients. Verification: HTTP replay tests and a test that no surface retries a write automatically before the key exists. |
| 5 | Proposed | UI-007 requires a class filter only when records of more than one class can be stored. Rationale: managed zones store class IN only (writes with CH or HS are rejected, AUTH-010), so a class filter or column can only ever show one value and adds noise to every record table. Driver: UX walkthrough item UX-27. Affected IDs: UI-007 (related: AUTH-010, MGMT-023). Compatibility: no API change; the API `class` list filter remains, and the UI must add the filter when a second class becomes storable. Verification: the UI-007 browser checks are unchanged; the AUTH-010 parity checks prove that only IN is storable. |
| 6 | Approved by the product owner on 2026-11-07 | AUTH-001 states the RCODE for a query the server is not authoritative for and cannot recurse for: REFUSED, with AA=0 and RA=0. Rationale: RFC 1035 §4.1.1 defines SERVFAIL as a problem with the name server and REFUSED as a refusal by policy; an authoritative-only server that does not serve a name has no fault, and a SERVFAIL makes clients retry or mark the server as failing. Driver: November 2026 authoritative audit finding AUTH-A-11 (issue #39). Affected IDs: AUTH-001 (related: WIRE-001 for the RA bit). Compatibility: clients of an authoritative-only server see REFUSED instead of SERVFAIL for names and classes outside every served zone; servers with a resolver are unchanged. Verification: listener tests for the shared handler and the UDP fast path, including a served zone with an out-of-zone name and a class no zone serves. |

The structure uses requirements IDs, explicit verification methods, and traceability as systems-engineering practice. This is not a claim of NASA, ECSS, or other aerospace certification. NASA's handbook describes bidirectional traceability and verification against requirements; rDNS applies those principles at software scale ([NASA Systems Engineering Handbook](https://science.nasa.gov/wp-content/uploads/2023/04/nasa_systems_engineering_handbook_0.pdf), [NASA SWE-052](https://swehb.nasa.gov/display/SWEHBVD/SWE-052+-+Bidirectional+Traceability)).

## 1. Mission, boundaries, and assumptions

### 1.1 Mission

Provide one Rust service that can resolve DNS recursively, serve configured zones authoritatively, or do both. Provide one PostgreSQL-backed control plane exposed consistently through REST API, `rdns-admin`, MCP, and the authenticated web UI.

### 1.2 Product boundary

- DNS protocol behavior belongs to the Rust data plane.
- PostgreSQL is the source of truth for database-managed zones, records, revisions, and server settings that are explicitly declared database-managed.
- The in-memory zone catalog is a serving representation; a DNS query MUST NOT synchronously query PostgreSQL per request.
- REST is the canonical remote management contract. CLI, MCP, and UI are adapters and MUST NOT create independent persistence or validation paths.
- `rdns-control` is a local process-control interface. It is not a fifth remote management surface and is excluded from the 1:1 CRUD contract unless a capability is deliberately promoted to the REST API.
- The web UI can be deployed separately and reached through a same-origin reverse proxy. The management API does not need to be publicly exposed.
- PostgreSQL is the selected managed-zone backend. S3 and SQLite are not requirements for this product baseline.

### 1.3 Operating assumptions

The baseline is a single administrative trust domain. Multi-tenant isolation, delegated operator roles, and arbitrary provider integrations are future capabilities and MUST NOT be implied by the single-token implementation. Recursion is a security-sensitive service and MUST be ACL-restricted unless the operator explicitly enables a public resolver profile.

### 1.4 Requirement verification notation

Each requirement has an ID and a primary verification method:

| Code | Method | Meaning |
|---|---|---|
| T | Test | Execute a test against the specified binary/service and assert observable results. |
| A | Analysis | Review a reproducible calculation, static result, schema, or configuration. |
| I | Inspection | Inspect an artifact or rendered interface against a checklist. |
| D | Demonstration | Execute an operator/user workflow in the real product. |
| V | Validation | Obtain recorded stakeholder acceptance that representative end-to-end use meets the intended operational need. |

One method may be supplemented by others. Passing unit tests alone does not verify an end-to-end requirement. Test evidence MUST identify the requirement ID, test ID, Git commit, binary or image digest where applicable, environment, result, and retained output.

### 1.5 Requirement sources and allocation

The source register distinguishes stakeholder intent from standards obligations. This distinction prevents a product preference from being represented as an RFC requirement.

| Source ID | Source / driver |
|---|---|
| NEED-001 | Stakeholder request: one recursive and authoritative Rust DNS service, independently configurable and usable together. |
| NEED-002 | Stakeholder decision: PostgreSQL is the managed-zone backend; S3 and SQLite are excluded from this target. |
| NEED-003 | Stakeholder request: operational zone/record management through REST API, CLI, MCP, and web UI with equivalent capabilities. |
| NEED-004 | Stakeholder request: reusable UI, high operational usability, theme tokens/settings, and English/Italian localization. |
| NEED-005 | Stakeholder request: broad record-type coverage, RFC conformance evidence, import/adoption, export, and statistics. |
| NEED-006 | Stakeholder request: reproducible, rigorous performance evidence tied to build and Git hash. |
| STD-DNS | Applicable RFC sections and the pinned IANA DNS Parameters registry, listed in Section 12. Applicability depends on the feature and server role. |
| BASELINE | Code snapshot at the commit recorded in Section 14. This is evidence about current implementation, not a source of new requirements. |
| PROCESS | Verification/traceability practice informed by the cited NASA handbook; not an external compliance obligation. |

Requirement allocation: SYS/ARCH/AUTH/REC/WIRE/RR derive from NEED-001 and STD-DNS; MGMT/API/CLI/MCP derive from NEED-003; UI derives from NEED-003 and NEED-004; IO/OPS derive from NEED-005; PERF derives from NEED-006; SEC and VER are product assurance constraints applied across the NEED sources. This allocation is a navigation aid, not sufficient traceability by itself. Before implementation is accepted, the verification ledger MUST map each requirement ID to its exact NEED/STD source(s), applicable RFC section(s) or a reasoned “not applicable,” test/inspection ID(s), implementation location, tested commit/build identity, result, and retained evidence. The ledger MUST identify orphan requirements and uncovered NEED/RFC obligations in both directions.

## 2. Product release boundaries

Features are delivered in gated capability increments. A later increment MUST NOT be described as complete merely because an earlier increment works.

| Increment | Acceptance boundary |
|---|---|
| **B0: Managed DNS baseline** | Authenticated zone/record CRUD; the structured types in RR-005; representative read-only demo; live UI path; CLI and MCP parity for B0 operations; authoritative DNS UDP/TCP; recursive forwarding/iteration as configured; PostgreSQL persistence; repeatable integration evidence. Generic RFC 3597 writes are enabled only when their B0 persistence/API/CLI/MCP/UI/wire path is verified; import/export round-trip acceptance belongs to B1. |
| **B1: Operator workflow** | Validated zone import/preview/export, a tested PostgreSQL backup/restore runbook, useful statistics and query diagnostics, global settings with effective values, audit events, and formal accessibility/localization release gates. Database backup/restore is deployment maintenance, not a remote DNS management API operation. |
| **B2: Authoritative service lifecycle** | Primary/secondary roles, AXFR/IXFR, NOTIFY, TSIG, secure dynamic update, transfer access control, and DNSSEC signing/key lifecycle, each separately verified. |
| **B3: Resolver assurance and transports** | Adversarial DNSSEC interoperability, RFC 5011, QNAME minimization, serve-stale boundaries, DNS64 profile, and separately qualified DoT/DoH/DoQ listener or upstream profiles. |

**SYS-001 [I]:** Every release artifact MUST declare the highest fully accepted increment and list incomplete requirements by ID. A requirement may be deferred only by explicit disposition in the release evidence.\
**SYS-002 [T]:** The release gate MUST fail when a requirement marked required for that release has no passing evidence for the candidate commit.

## 3. System architecture requirements

**ARCH-001 [T]:** The DNS query path MUST answer from bounded in-memory state and MUST NOT issue a synchronous database query for each DNS request.\
**ARCH-002 [T]:** A committed zone/record change MUST become visible to the authoritative serving catalog within a documented, measured propagation bound. The bound is a release parameter, not the word “prompt.”\
**ARCH-003 [T]:** A failed persistence transaction MUST leave both the database state and served catalog at the last committed version. A transaction that changes multiple records MUST publish either the complete committed version or none of it.\
**ARCH-004 [T]:** A failed zone load or import MUST leave the last known-good serving version active.\
**ARCH-005 [I]:** Protocol, resolver, authoritative catalog, persistence, API, CLI, MCP adapter, and UI domains MUST have documented module boundaries; DNS protocol primitives MUST NOT depend on UI or database implementation modules.\
**ARCH-006 [T]:** API, CLI, MCP, and UI contract models MUST be generated from one schema or checked for drift by a reproducible contract test.
**ARCH-007 [T]:** Catalog invalidation/reload MUST recover from missed, coalesced, duplicated, or reordered database notifications and listener restarts. The loader MUST compare committed zone revisions and MUST NOT let an older snapshot replace a newer one. Notification loss recovery MUST meet the measured propagation bound in ARCH-002.
**ARCH-008 [T]:** Zone construction and reload MUST enforce record/RRset limits without rescanning all previously loaded records for each insertion. Total index/build work MUST scale no worse than O(N log N) for N accepted records, excluding codec cost; deterministic operation-count tests and the release benchmark profile MUST detect a regression to quadratic behavior.\
**ARCH-009 [T]:** With a catalog snapshot configured, a server that cannot reach PostgreSQL at startup MUST serve the last catalog PostgreSQL confirmed, within the configured maximum age, MUST report it in health, and MUST refuse management and RFC 2136 writes until PostgreSQL is reachable and its schema verified. A snapshot that fails its checksum, and a PostgreSQL that rejects the server's credentials, MUST still stop the start.

```text
DNS clients ── Do53 / qualified optional transports ── rDNS data plane
                                                     ├── recursive resolver + cache
                                                     ├── authoritative catalog
                                                     ├── optional RPZ policy
                                                     └── metrics / local control

Web UI ─┐
CLI ────┼── versioned REST API ── PostgreSQL
MCP ────┘
```

## 4. DNS data-plane requirements

### 4.1 Authoritative behavior

**AUTH-001 [T]:** Authoritative answers MUST set authoritative status correctly and return the correct longest matching zone, parent/child zone cut, referral, glue, wildcard, empty-nonterminal, alias, and negative-answer behavior for each supported feature. Referral responses MUST include all available in-domain glue, or set TC when message-size limits prevent including it, per [RFC 9471 §§3.1–3.2](https://www.rfc-editor.org/rfc/rfc9471.html#section-3). Tests MUST include nested active zones and names that exist only as ancestors of active owners. A server with no recursive resolver for the client MUST answer a query for a name outside every served zone, or for a class no served zone has, with REFUSED ([RFC 1035 §4.1.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.1.1)), AA=0 and RA=0.\
**AUTH-002 [T]:** NXDOMAIN and NODATA responses MUST include authoritative negative SOA data with TTL behavior conforming to the applicable negative-caching rules in [RFC 2308 §3](https://www.rfc-editor.org/rfc/rfc2308.html#section-3) and [§5](https://www.rfc-editor.org/rfc/rfc2308.html#section-5).\
**AUTH-003 [T]:** SOA MUST be a zone-apex property in the management model. It MUST be represented as a synthesized zone record on the wire and MUST NOT be creatable as an unrelated ordinary record.\
**AUTH-004 [T]:** Every committed mutation of an existing zone's DNS records, including inactive records, or of the SOA fields/TTL MUST select exactly one serial policy per transaction: auto-advance by one modulo 2^32, or use an explicit operator-supplied serial whose forward difference is in `[1, 2^31-1]` under [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982.html). A failed transaction or true no-op MUST NOT advance the serial. An explicit non-advancing or half-range-ambiguous serial MUST be rejected. Tests MUST cover `0`, `2^32-1`, wrap to zero, half-range ambiguity, one serial change for a multi-record transaction, and rollback. Every write response MUST expose the committed serial.\
**AUTH-005 [T]:** A zone update MUST be atomic from the serving resolver's perspective: queries observe either the old complete version or the new complete version, never a partial RRset.\
**AUTH-006 [T]:** Primary/secondary transfer support MUST NOT be claimed until AXFR, IXFR, NOTIFY, TSIG policy, access controls, interruption/retry behavior, and transfer integrity have passing interoperability tests.\
**AUTH-007 [T]:** Dynamic update MUST remain disabled unless authentication, authorization, prerequisite evaluation, atomic commit, SOA serial handling, and audit evidence all pass.\
**AUTH-008 [T]:** DNSSEC record storage MUST be reported separately from zone signing, key rollover, and authenticated authoritative responses.
**AUTH-009 [T]:** A zone MUST NOT be active in the serving catalog unless its apex has the synthesized SOA and at least one active NS RRset of the zone's class, as required by [RFC 2181 §6.1](https://www.rfc-editor.org/rfc/rfc2181.html#section-6.1). Zone creation MUST default to an inactive draft because the B0 create operation does not atomically create apex NS records; an active create or activation MUST fail with actionable diagnostics until the apex NS requirement is met. Disabling a zone MUST remove it from authoritative answers without deleting its managed data.
**AUTH-010 [T]:** Each zone MUST have exactly one DNS class; its synthesized SOA and every stored record MUST use that class, preserving the class-specific namespace model in [RFC 1034 §3.6](https://www.rfc-editor.org/rfc/rfc1034.html#section-3.6). B0 MUST support IN, and authoritative lookup MUST select records only from the queried class. Non-IN classes MAY be enabled only after class is part of zone identity and independently preserved through persistence, API, CLI, MCP, UI, and wire serving. Until then, non-IN writes and mixed-class legacy zones MUST be rejected or quarantined with explicit diagnostics; they MUST NOT be merged into an IN RRset.
**AUTH-011 [T]:** SOA serial and timer fields MUST preserve their unsigned 32-bit values end-to-end as defined for SOA RDATA in [RFC 1035 §3.3.13](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.13), without signed narrowing or wrap other than the serial arithmetic required by RFC 1982. The SOA RR TTL is a separate DNS TTL field and MUST follow the [RFC 2181 maximum](https://www.rfc-editor.org/rfc/rfc2181.html#section-8). Negative values and values above the applicable wire/TTL range MUST be rejected before persistence; boundary tests MUST cover zero, maximum, and overflow for each field.

### 4.2 Recursive behavior

**REC-001 [T]:** Resolver mode MUST report whether it is iterative or forwarding and the effective upstream policy. An empty forwarder list MUST have explicit tested semantics. Recursive roles are defined in [RFC 1034 §5](https://www.rfc-editor.org/rfc/rfc1034.html#section-5) and [RFC 1035 §7](https://www.rfc-editor.org/rfc/rfc1035.html#section-7).\
**REC-002 [T]:** Iterative resolution MUST validate referral progress, bailiwick/glue, alias chains, retry/failover, timeouts, loop bounds, and UDP truncation fallback to TCP. Referral and alias behavior MUST follow [RFC 1034 §§4.3.2 and 5.3](https://www.rfc-editor.org/rfc/rfc1034.html#section-4.3.2), DNS message semantics [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html), and transport fallback [RFC 7766 §§5 and 6.2.4](https://www.rfc-editor.org/rfc/rfc7766.html#section-5).\
**REC-003 [T]:** Positive and negative cache entries MUST respect TTL and expiry semantics ([RFC 2181 §8](https://www.rfc-editor.org/rfc/rfc2181.html#section-8), [RFC 2308 §§3–5](https://www.rfc-editor.org/rfc/rfc2308.html#section-3)) and remain within configured memory bounds. Cache eviction and flush operations MUST be observable. Serve-stale behavior is separately governed by [RFC 8767 §§4–6](https://www.rfc-editor.org/rfc/rfc8767.html#section-4).\
**REC-004 [T]:** DNSSEC validation states MUST distinguish Secure, Insecure, Bogus, and Indeterminate. The AD bit MUST be set only for a Secure answer; Bogus responses MUST follow tested SERVFAIL/CD behavior. A validating resolver MUST continue to validate RSASHA1 (5) and RSASHA1-NSEC3-SHA1 (7) signatures as required by [RFC 9905 §2](https://www.rfc-editor.org/rfc/rfc9905.html#section-2), while treating those algorithms as unsupported/insecure when no other supported signature validates. This legacy validation requirement MUST NOT be confused with signing policy: new DS, DNSKEY, and RRSIG data MUST NOT be created with algorithms 5 or 7.\
**REC-005 [T]:** The product MUST NOT claim full production DNSSEC validation until anchor rollover (RFC 5011), authenticated denial proofs, adversarial test fixtures, and external signed-zone interoperability are verified.\
**REC-006 [T]:** When enabled, `qname_minimization` MUST minimize iterative queries according to [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156.html), use the closest valid cached delegation and eligible cached intermediate data, apply authoritative negative cuts only when their scope is valid under [RFC 8020](https://www.rfc-editor.org/rfc/rfc8020.html), preserve the original client question and QTYPE semantics, bound query work across nested CNAME/DNSSEC resolution, and pass privacy and correctness tests. The setting MUST NOT silently claim minimization in forwarding mode, where the configured recursive upstream receives the original question. Cold/warm cache, delegation, negative-cut, DNSSEC validation, and fallback/error paths require deterministic tests. Existing source implements these paths, but the release gate remains open until the exact-source interoperability matrix and full requirement traceability are complete.\
**REC-007 [T]:** Serve-stale MUST define maximum stale age and response TTL behavior and follow [RFC 8767 §§4–6](https://www.rfc-editor.org/rfc/rfc8767.html#section-4). Deterministic tests MUST cover timeout, upstream error, recovery, refresh, and expiry.\
**REC-008 [T]:** DNS64 behavior MUST follow [RFC 6147](https://www.rfc-editor.org/rfc/rfc6147.html) and address embedding MUST follow [RFC 6052 §§2–3](https://www.rfc-editor.org/rfc/rfc6052.html#section-2). DNS64 MUST report supported prefix lengths and pass corresponding cases, including configurable AAAA exclusions, CNAME/DNAME traversal to terminal address data, PTR mapping for matching `ip6.arpa` Pref64/WKP addresses, unchanged Additional-section data, and CD+DO passthrough without cache or synthesis interference. With DNSSEC enabled, validate the original AAAA denial and A data before synthesis. Reject unsupported prefix lengths.\
**REC-009 [T]:** Recursive ACLs MUST restrict clients by default. Enabling open recursion MUST require explicit configuration and produce a persistent health warning. The security objective follows [RFC 5358](https://www.rfc-editor.org/rfc/rfc5358.html).
**REC-010 [I,T]:** Root hints MUST have recorded source, retrieval/review date, and content hash. Root priming MUST follow [RFC 9609](https://www.rfc-editor.org/rfc/rfc9609.html), which obsoletes RFC 8109. A release MUST verify the bundled data against the approved source artifact and exercise priming against a controlled fixture.

### 4.3 Policy engine (RPZ)

**POL-001 [T]:** When RPZ is enabled, configured policy sources MUST be validated and activated atomically; a failed refresh MUST preserve the last good policy set and expose the failure in health/status.\
**POL-002 [T]:** Policy precedence, matching rules, response action, and fail-open/fail-closed behavior MUST be explicit configuration with positive, negative, precedence, malformed-input, and reload-failure tests.\
**POL-003 [T]:** RPZ metrics MUST report bounded-cardinality match/action totals without exporting arbitrary queried names as labels.

### 4.4 Transports and extensions

**WIRE-001 [T]:** DNS over UDP and TCP MUST pass packet-boundary, truncation, malformed-message, timeout, and interoperability tests for each supported server mode. The acceptance matrix MUST cover UDP/TCP support and same-transport/same-connection responses ([RFC 7766 §5](https://www.rfc-editor.org/rfc/rfc7766.html#section-5)); connection reuse, unique in-flight message IDs, and pipelined queries ([§§6.2.1–6.2.1.1](https://www.rfc-editor.org/rfc/rfc7766.html#section-6.2.1)); concurrent-connection policy and idle/message timeouts ([§§6.2.2–6.2.3](https://www.rfc-editor.org/rfc/rfc7766.html#section-6.2.2)); retries after teardown ([§6.2.4](https://www.rfc-editor.org/rfc/rfc7766.html#section-6.2.4)); response reordering and matching by message ID and, when present, QNAME/QCLASS/QTYPE ([§7](https://www.rfc-editor.org/rfc/rfc7766.html#section-7)); and two-octet framing with fragmented reads ([§8](https://www.rfc-editor.org/rfc/rfc7766.html#section-8)), alongside [RFC 1035 §§4.2.1–4.2.2](https://www.rfc-editor.org/rfc/rfc1035.html#section-4.2.1). RFC 7766 §9 is non-normative TCP Fast Open guidance and is not claimed as an implemented capability. Product acceptance additionally requires explicit negative-input and timeout tests for every supported mode; evidence for one mode or obligation MUST NOT be generalized to another.\
**WIRE-002 [T]:** EDNS(0) version handling, the DNSSEC OK (DO) bit, advertised UDP payload negotiation, malformed OPT behavior, and every EDNS option the implementation claims to support MUST be individually tested. Unknown option codes MUST be ignored as required by [RFC 6891 §6.1.2](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.2). OPT uniqueness and response behavior MUST follow [RFC 6891 §§6.1.1 and 7](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.1); version and flag fields MUST follow [§§6.1.3–6.1.4](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.1.3); payload sizing MUST follow [§§6.2.3–6.2.5](https://www.rfc-editor.org/rfc/rfc6891.html#section-6.2.3); DO MUST be copied to the response as required by [RFC 3225 §3](https://www.rfc-editor.org/rfc/rfc3225.html#section-3). When a validating resolver returns an insecure or SERVFAIL answer after authenticating unsupported NSEC3 iteration parameters, it SHOULD include EDE info-code 27 as described by [RFC 9276 §3.2](https://www.rfc-editor.org/rfc/rfc9276.html#section-3.2); it MUST NOT emit that code when it ignored the unsupported parameter without authenticating the signature. The EDE option wire format MUST follow [RFC 8914 §2](https://www.rfc-editor.org/rfc/rfc8914.html#section-2).\
**WIRE-003 [T]:** DoT ([RFC 7858](https://www.rfc-editor.org/rfc/rfc7858.html)), DoH ([RFC 8484](https://www.rfc-editor.org/rfc/rfc8484.html)), and DoQ ([RFC 9250](https://www.rfc-editor.org/rfc/rfc9250.html)) MUST be tracked as independent listener and upstream capabilities, including enabled state and support limitations. Evidence for one transport MUST NOT satisfy another transport's acceptance.\
**WIRE-004 [T]:** Each enabled encrypted transport MUST define and test its applicable identity and trust model (DoT: RFC 7858 §§3.1–3.2 and usage profile; DoH: RFC 8484 §§3–5 and HTTPS identity; DoQ: RFC 9250 §§4–5 with QUIC/TLS requirements in [RFC 9001](https://www.rfc-editor.org/rfc/rfc9001.html)), certificate/key provisioning and reload/expiry behavior, message and connection limits, timeouts, observable operational metrics, and end-to-end interoperability. An enabled transport with an unverified lifecycle or trust boundary MUST remain an explicit open release gap.\
**WIRE-005 [I]:** The product capability contract (MGMT-001) and operator UI MUST distinguish implemented, enabled, disabled, unsupported, and partially supported options per transport, with the effective listener/upstream role and limits.

## 5. Resource-record requirements

### 5.1 One registry, separate levels of support

The IANA DNS Parameters RR registry is the source for allocated names, codes, references, and lifecycle status. Registry refresh MUST be reviewed and pinned in the repository; builds MUST NOT make nondeterministic network calls to IANA.

For every RR type, the support catalog MUST record separate values for: protocol code/name, registry lifecycle, query-only/meta/data category, wire decode/encode, zone-file presentation parse/format, PostgreSQL persistence, REST validation, CLI, MCP, UI, and evidence IDs.

**RR-001 [T]:** Each release source tree MUST contain a pinned IANA DNS Parameters snapshot under `spec/iana/`, with source URI, retrieval date, and SHA-256 recorded in a manifest. An offline deterministic check MUST detect new/changed RR entries and produce a reviewable diff; it MUST NOT auto-enable a new type for writes or fetch mutable registry data during a build.\
**RR-002 [T]:** Every accepted assigned data RRTYPE MUST be losslessly handled through persistence, API, CLI, MCP, UI, and DNS wire in its enabling increment. B1 import/export MUST preserve every accepted type. Use verified typed codecs or [RFC 3597 §5](https://www.rfc-editor.org/rfc/rfc3597.html#section-5) generic representation. Unsupported types MUST be rejected and recorded as release-blocking; opaque handling MUST NOT be labeled structured support.\
**RR-003 [T]:** Every accepted non-typed data RRTYPE MUST use RFC 3597 presentation syntax (`TYPE####` and `\# length hex-data`) with exact byte-length checks and database/API/wire round-trip tests before writes; B1 requires import/export round trips ([RFC 3597 §5](https://www.rfc-editor.org/rfc/rfc3597.html#section-5)).\
**RR-004 [T]:** Query/meta types such as ANY, OPT, AXFR, and IXFR MUST be handled only in protocol roles and rejected as ordinary zone data. Reserved/private-use/obsolete values require a deliberate policy ([RFC 6895 §§2.1–2.3](https://www.rfc-editor.org/rfc/rfc6895.html#section-2.1), [RFC 3597 §5](https://www.rfc-editor.org/rfc/rfc3597.html#section-5)).\
**RR-005 [T]:** The first structured-record increment MUST provide parsers, canonical formatters, validators, UI help, and cross-surface tests for A, AAAA, NS, CNAME, PTR, MX, TXT, SRV, CAA, DS, DNSKEY, RRSIG, NSEC, NSEC3, SVCB, HTTPS, HINFO, SSHFP, TLSA, NAPTR, DNAME, RP, LOC, CERT, OPENPGPKEY, SMIMEA, CDS, CDNSKEY, CSYNC, ZONEMD, and URI. Any additions/removals require a reviewed specification change.\
**RR-006 [T]:** SPF version 1 MUST be provisioned as TXT. Legacy SPF RR MAY be stored only as explicitly labeled legacy/opaque data, not the normal workflow ([RFC 7208 §3.1](https://www.rfc-editor.org/rfc/rfc7208.html#section-3.1)).\
**RR-007 [T]:** SOA edits MUST use the zone settings workflow defined by AUTH-003. SOA MUST NOT appear as a normal create-record choice.

### 5.2 DNS semantic constraints

**RR-008 [T]:** CNAME exclusivity MUST be enforced for ordinary owner data, allowing only DNSSEC-required co-located RRSIG/NSEC ([RFC 1034 §3.6.2](https://www.rfc-editor.org/rfc/rfc1034.html#section-3.6.2), [RFC 4035 §3.1.3](https://www.rfc-editor.org/rfc/rfc4035.html#section-3.1.3)). Tests MUST cover unsigned/signed CNAME, forbidden coexistence, and rollback.\
**RR-009 [T]:** RRset identity MUST include owner, class, and type. Every member of an active RRset MUST have the same TTL as required by [RFC 2181 §5.2](https://www.rfc-editor.org/rfc/rfc2181.html#section-5.2), and every record TTL MUST be at most `2^31-1`; the API MUST reject mismatches rather than silently inherit the first record's TTL. Duplicate detection MUST use canonical wire RDATA semantics, not raw presentation-string equality. RRset duplicate, owner scope, TTL, class, RDATA bounds, and zone-apex validation MUST use one canonical server/API validation path for every management surface; client-side checks MAY improve feedback but MUST NOT replace it.\
**RR-010 [T]:** DNS names MUST use a documented IDNA profile ([RFC 5890](https://www.rfc-editor.org/rfc/rfc5890.html), [RFC 5891](https://www.rfc-editor.org/rfc/rfc5891.html)): input form, A-label storage/wire form, U-label display, normalization, invalid-label behavior, and round-trip expectations. Raw DNS labels that are not IDNA hostnames MUST not be rejected solely for failing application hostname policy.\
**RR-011 [T]:** Presentation parsing MUST preserve TXT character-string boundaries and bytes; a plain text editor MUST warn if a multi-string TXT RR would be flattened or changed ([RFC 1035 §3.3.14](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.14)).\
**RR-012 [T]:** SVCB/HTTPS validation MUST check priority, target, parameter keys, mandatory-key references, duplicates, ordering/canonicalization, alias-mode constraints, and unknown-key preservation against [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460.html) and applicable updates.
**RR-013 [T]:** Typed RDATA MUST be fully decoded and validated before persistence, including field ranges, required fields, internal lengths, and absence of trailing or truncated data. Malformed input MUST return a field-specific error and leave zone state, SOA serial, management revision, and serving catalog unchanged. Property/fuzz tests MUST exercise parser boundaries for each typed codec.

The standard RR code list is intentionally not the full set of structured types. New registrations are supported through RR-003 until a typed implementation is proposed, reviewed, and verified. Meta, reserved, and obsolete records are classified by the pinned IANA snapshot, not a handwritten assumption.

## 6. Management contract and surface parity

### 6.1 Parity definition

“1:1 parity” means the same domain operation, authorization outcome, validation, defaults, committed state, and error meaning are available on all four remote surfaces. It does **not** mean identical interaction: UI forms, CLI flags, MCP tools, and HTTP verbs differ. Long-running or large operations MAY use jobs, but every surface MUST be able to start, inspect, and cancel the same job.

The parity gate applies to zone/record management and read-only operational status. Host-local process controls remain under `rdns-control`; they enter the parity set only if deliberately promoted to remote administration.

### 6.2 Required operation catalog

The following is the target API contract. Exact JSON schemas and error codes MUST be defined in OpenAPI before implementation of each operation.

| ID | Increment | REST operation | CLI operation | MCP tool | UI workflow |
|---|---|---|---|---|---|
| MGMT-001 | B0 | `GET /api/v1/capabilities` (server/API schema versions, mode, effective capabilities) | `capabilities` | `dns_capabilities` | Feature/version rendering |
| MGMT-002 | B0 | `GET /api/v1/health` (process, database, and listener readiness; authenticated) | `health` | `dns_health` | Health/status page |
| MGMT-003 | B0 | `GET /api/v1/zones` | `zones list` | `dns_list_zones` | Searchable zones table |
| MGMT-004 | B0 | `GET /api/v1/zones/{zone}` | `zones get` | `dns_get_zone` | Zone detail |
| MGMT-005 | B0 | `POST /api/v1/zones` (inactive draft by default) | `zones create` | `dns_create_zone` | Create draft and apex-NS setup flow |
| MGMT-006 | B0 | `PATCH /api/v1/zones/{zone}` | `zones update/enable/disable` | `dns_update_zone` | Edit/settings/status |
| MGMT-007 | B0 | `DELETE /api/v1/zones/{zone}` | `zones delete` | `dns_delete_zone` | Confirmed zone delete |
| MGMT-008 | B0 | `GET /api/v1/zones/{zone}/records` | `records list` | `dns_list_records` | Filter/sort/page records |
| MGMT-009 | B0 | `GET /api/v1/zones/{zone}/records/{id}` | `records get` | `dns_get_record` | Record detail/edit |
| MGMT-010 | B0 | `POST /api/v1/zones/{zone}/records` | `records create` | `dns_create_record` | Type-aware create form |
| MGMT-011 | B0 | `PUT /api/v1/zones/{zone}/records/{id}` | `records update/enable/disable` | `dns_update_record` | Type-aware edit/status |
| MGMT-012 | B0 | `DELETE /api/v1/zones/{zone}/records/{id}` | `records delete` | `dns_delete_record` | Confirmed record delete |
| MGMT-013 | B1 | `POST /api/v1/imports/validate` | `zones import --validate` | `dns_validate_import` | Import preview |
| MGMT-014 | B1 | `POST /api/v1/imports` | `zones import` | `dns_start_import` | Apply reviewed import |
| MGMT-015 | B1 | `GET /api/v1/jobs/{id}` / `DELETE /api/v1/jobs/{id}` | `jobs get/cancel` | `dns_get_job` / `dns_cancel_job` | Job progress/cancel |
| MGMT-016 | B1 | `GET /api/v1/zones/{zone}/export` | `zones export` | `dns_export_zone` | Download zone |
| MGMT-017 | B1 | `GET /api/v1/stats` and `/api/v1/zones/{zone}/stats` | `stats` | `dns_get_stats` | Dashboard/statistics |
| MGMT-018 | B1 | `GET /api/v1/settings` / `PATCH /api/v1/settings`; `GET /api/v1/forward-zones` / `PUT`, `DELETE /api/v1/forward-zones/{zone}` | `settings get/set`; `forward-zones list/set/delete` | `dns_get_settings` / `dns_update_settings`; `dns_list_forward_zones` / `dns_set_forward_zone` / `dns_delete_forward_zone` | Global settings; forward zones |
| MGMT-019 | B1 | `GET /api/v1/audit` | `audit list` | `dns_list_audit_events` | Audit history |
| MGMT-020 | B1 | `POST /api/v1/cache/flush` / `POST /api/v1/cache/flush-name` | `cache flush` | `dns_flush_cache` / `dns_flush_name` | Confirmed cache controls |
| DIAG-001 | B1 | `POST /api/v1/diagnostics/query` | `diagnostics query` | `dns_diagnose_query` | DNS query diagnostic |

**MGMT-021 [T]:** Every catalog row MUST have an OpenAPI operation ID, JSON request/response schema, success/error cases, auth policy, idempotency policy, limits, and four-surface adapter test before being marked accepted.\
**MGMT-022 [T]:** A parity test MUST run the same operation fixture through API, CLI, MCP, and authenticated UI and compare normalized responses and final database/catalog state.\
**MGMT-023 [T]:** Pagination, filtering, sorting, and type-specific validation MUST have identical semantics across surfaces; adapters MUST NOT silently discard fields.\
**MGMT-024 [T]:** Writes MUST be transactional. Each zone MUST maintain a monotonically increasing management revision and expose it as an opaque strong ETag on zone/record reads and writes; collection responses MUST expose the single zone revision in response metadata. Every write affecting an existing zone MUST send the expected ETag as a precondition and verify it inside the same transaction that locks and changes the zone; stale writes MUST return a conflict without changing data or SOA serial. Revision exhaustion MUST fail closed, never wrap. Retries MUST be limited to operations declared idempotent or protected by an idempotency key. No-op writes MUST be explicitly defined and MUST NOT manufacture a revision or serial change.\
**MGMT-025 [T]:** API errors MUST contain a stable machine-readable code, field/path when applicable, human message, and request ID; they MUST NOT contain SQL, credentials, stack traces, or secret values.\
**MGMT-026 [T]:** Capabilities responses MUST expose server version, API schema version, server mode, effective enabled transports/features, and unsupported/partial feature state without returning secrets. Every client MUST render the same effective capability state.
**MGMT-027 [T]:** Asynchronous jobs MUST expose queued, running, succeeded, failed, cancellation-requested, and cancelled states with timestamps, bounded progress, and a safe terminal error. Cancellation MUST report the actual outcome at the commit boundary: an already committed atomic operation MUST remain succeeded, never falsely appear cancelled. Job inspection/cancellation MUST use the same authorization and normalized state on all four surfaces; retention MUST be explicit and MUST NOT remove active jobs.
**MGMT-028 [T]:** Every server setting MUST declare type, units where applicable, validation/range, default, effective value/source, mutability, and restart/reload behavior in the shared schema. Each setting MUST have deterministic precedence across supported configuration sources; updates MUST report the effective post-update state and pass behavior tests, not merely persist a value.
**MGMT-029 [T]:** Before any client surface retries a write automatically (for example an unattended client or an agent that retries on its own), the API MUST accept an `Idempotency-Key` header on every write. The key MUST be scoped to the authenticated principal; the server MUST store the request fingerprint and the final response in the same transaction as the write, return the stored response for a replay with the same key and fingerprint without applying the write again, reject reuse of a key with a different request, and bound key retention by time and by count. Until the key exists, client surfaces MUST NOT retry a write automatically.\

The current implementation provides authenticated `GET /api/v1/zones/{zone}/records/{id}` and exposes it through `rdns-admin records get`, MCP `dns_get_record`, and the UI record edit workflow. The parity runner verifies the returned record and zone ETag, invalid/missing IDs, and the authenticated UI path. Its operation-specific OpenAPI 3.1 contract is `spec/openapi/mgmt-009-record-read.openapi.json`; `tests/openapi/check_mgmt_009.py` checks its route, model fields, auth, ETag, errors, and in-flight limit and runs before the parity stack. This fragment does not constitute the complete API-001 document or a CI compatibility workflow. Import/export, settings, audit, diagnostics, cache controls, and the complete stats contract remain target changes unless separately listed as implemented and evidenced.

**DIAG-002 [T]:** Query diagnostics MUST disclose whether they use authoritative lookup, cache, forwarding, or iteration; accept a bounded QNAME/QTYPE/QCLASS and explicit resolver flags; enforce recursion ACLs and rate limits; and return response sections, flags, elapsed time, and a request ID. They MUST NOT expose secrets or unbounded internal traces. The same fixture MUST produce equivalent normalized results through API, CLI, MCP, and UI.\
**OPS-006 [T]:** PostgreSQL backup/restore MUST use documented deployment/operator procedures and native PostgreSQL consistency tools. Restore MUST be tested into an empty disposable instance. The management API, UI, and MCP MUST NOT expose raw database credentials or unrestricted database dumps.

### 6.3 API, CLI, and MCP constraints

**API-001 [T]:** The versioned REST API MUST publish OpenAPI and schema compatibility checks in CI.\
**API-002 [T]:** Collection routes MUST have stable ordering, bounded page size, and explicit cursor semantics.\
**API-003 [T]:** Destructive single-target writes MUST require exact-target confirmation and a current revision precondition. Bulk writes MUST require a server-issued preview identifier bound to the normalized request and affected revisions, with expiry and single-use semantics. REST MUST reject missing, mismatched, expired, or reused confirmation material; a client-only confirmation prompt is insufficient. CLI and MCP MUST require operator confirmation and send the same server-verifiable material. The UI MUST name the exact affected objects and preview changes before commit.\
**CLI-001 [T]:** `rdns-admin` MUST provide stable human and JSON output, exit-code semantics, timeouts, and safe retries; tokens MUST come from a protected environment/secret source and MUST NOT be accepted as command-line literal values.\
**MCP-001 [T]:** MCP MUST use the same API schemas/validation, correct stdio framing, protocol negotiation, bounded timeouts, structured results, and stderr-only diagnostics. Tool metadata MUST disclose read/write effects and destructive confirmation.\
**MCP-002 [T]:** MCP MUST NOT connect directly to PostgreSQL or request database credentials from the caller/model.

## 7. Import, export, and recovery

“BIND master-file import” MUST be a declared grammar profile, not an unqualified compatibility claim.

**IO-001 [T]:** Each importer MUST publish its exact accepted format profile and limits. The canonical JSON v1 profile accepts only the versioned `secure-dns-manager.zone-export` document; it rejects unknown fields, unsupported versions, malformed/unsupported records, and over-limit input without partial application. The BIND master-file profile is a separate conversion to that document, declared in `docs/api.md`, and MUST publish support/disposition for `$ORIGIN`, `$TTL`, omitted owners, multiline records, escapes, comments, RFC 3597, `$INCLUDE`, and `$GENERATE`. Unsupported input MUST fail with source/record location and reason; it MUST never be silently skipped or truncated.\
**IO-002 [T]:** Import validation MUST be side-effect free and return a deterministic preview of creates, updates, deletes, conflicts, warnings, and unsupported data.\
**IO-003 [T]:** Import apply MUST be atomic per zone; replace/synchronize behavior MUST be a separate explicit mode with a preview and confirmation. A successful apply MUST advance the SOA serial and management revision exactly once per changed zone, regardless of the number of imported records; failed or no-op applies MUST change neither.\
**IO-004 [T]:** Canonical JSON export/import MUST preserve zone metadata, owner, numeric type, class, TTL, active state, and exact opaque/typed RDATA semantics. Existing-zone import treats the source SOA serial as provenance: a semantic no-op preserves the local serial, while a changed import advances the local serial exactly once under IO-003/AUTH-004; a new-zone import preserves the source serial. Preview MUST show source and effective serials. Round-trip tests MUST compare canonical wire RDATA, not just presentation strings.\
**IO-005 [T]:** Backups MUST document PostgreSQL consistency boundaries, include integrity hashes, exclude secrets, and pass restore-to-empty-instance tests.\
**IO-006 [T]:** Comments/formatting preservation is optional only when the preview explicitly reports loss; DNS data loss is never optional.

Provider-specific adoption is deferred. A portable import/export and compare workflow is the baseline; no provider integration may be implied until it has its own adapter contract and test environment.

## 8. UI, accessibility, and localization

**UI-001 [T]:** The authenticated UI test MUST enter through the real bearer-token entry gate, authenticate requests against the configured API, and perform zone and record operations against disposable PostgreSQL-backed fixtures. Logout MUST remove the active browser credential and subsequent protected requests MUST fail authentication. Demo mode or mocked fetch is not evidence for this requirement. This is token-based single-admin access, not a username/password or server-side session system.\
**UI-002 [D]:** Demo mode MUST be visibly labeled, read-only, and isolated from live API state.\
**UI-003 [T]:** Every async workflow MUST expose loading, empty, validation, permission, conflict, partial/job, and server-error states appropriate to the operation.\
**UI-004 [I]:** All UI colors, typography, spacing, focus, elevation, density, and status styles MUST come from semantic design tokens. System/light/dark themes MUST be selectable in Settings; automatic mode MUST follow OS preference.\
**UI-005 [T]:** English and Italian MUST cover all user-facing UI strings; locale tests MUST fail on missing keys. Protocol names, type mnemonics, and DNS syntax MUST remain canonical.\
**UI-006 [I]:** Release UI MUST pass WCAG 2.2 AA checks for keyboard operation, focus visibility, labels, contrast, reduced motion, and screen-reader status.\
**UI-007 [T]:** Record tables, including nested tables, MUST support search, type/status filters, sorting, clear-filter, and bounded pagination/virtualization. When records of more than one class can be stored, record tables MUST also support a class filter. Every icon-only action MUST have an accessible name and confirmation for destructive changes.\
**UI-008 [T]:** The versioned, read-only demo MUST include a representative example zone and deterministic records covering every structured record form in the current UI catalog, plus active/inactive and filter states. Demo fixtures MUST never be written to PostgreSQL or presented as live server data.\
**UI-009 [I]:** UI assets adapted from `fabriziosalmi/secure-proxy-manager` and bundled fonts MUST retain their applicable copyright/license notices. A release inspection MUST compare `ui/THIRD_PARTY_NOTICES.md` and bundled license files against the shipped assets.\
**UI-010 [T]:** Theme and locale preferences MUST be browser-local in the single-admin baseline; they MUST NOT be written to server-global settings or shared across operators. Server settings MUST be clearly separated and labeled by effective value, restart requirement, and secret/read-only status.
**UI-011 [T]:** Zone creation MUST clearly indicate that the new zone is an inactive draft, guide the operator to add an apex NS RRset, and explain the exact activation validation failure. The flow MUST show the zone's serving state and committed SOA serial after each successful step.

Session-only browser token storage limits persistence but does not protect a token from same-origin script execution. Production acceptance MUST therefore also verify HTTPS on every remote network path, a restrictive CSP, dependency/script integrity policy, safe error logging, and an XSS threat review. A private LAN is not an exemption from transport protection.

## 9. Security and operational controls

**SEC-001 [T]:** Health endpoints MUST disclose no secrets and MUST distinguish process readiness from database/API readiness.\
**SEC-002 [T]:** Every management route, including capabilities and readiness health, MUST require authentication, except the routes that a person signs in with (SEC-015), which reveal only the name of the identity provider. A deployment MAY expose a separate liveness-only probe with no database, listener, configuration, or zone details; it MUST be explicitly configured and tested. Authentication failures MUST not reveal whether a zone exists.\
**SEC-003 [T]:** Bearer tokens MUST be high entropy, rotatable, revocable, excluded from logs/URLs/CLI arguments, and accepted only over loopback or HTTPS. Plain HTTP over a network MUST be rejected or explicitly blocked by deployment policy.\
**SEC-004 [T]:** Recursive access MUST be denied outside configured ACLs by default. The public-resolver profile MUST be an explicit opt-in with rate, concurrency, memory, and abuse limits.\
**SEC-005 [T]:** Parsers and network handlers MUST have explicit bounds for packet bytes, decompression/name traversal, request concurrency, recursion depth, database pool, queue size, transfers, imports, and output size. Tests MUST include boundary and exhaustion cases.\
**SEC-006 [T]:** SQL MUST be parameterized; failed API operations MUST not disclose database internals.\
**SEC-007 [T]:** Audit records MUST identify authenticated principal, operation, target, timestamp, request ID, outcome, and resulting revision; tokens and sensitive RDATA MUST be redacted by default.\
**SEC-008 [T]:** Graceful shutdown MUST stop accepting new work, bound in-flight completion, and preserve transaction/catalog consistency.\
**SEC-009 [T]:** Every security check added to meet a requirement MUST have a break test that fails when the check is disabled.\
**SEC-010 [T]:** In single-token mode, audit events MUST identify a configured stable operator label; they MUST NOT store the bearer token, its reversible representation, or a token-derived identifier.
**SEC-011 [T]:** Management reads MUST NOT return raw configuration-secret values after they are submitted. They MUST expose only configured/effective status and source metadata. Omitted secret fields in an update MUST preserve the current value; rotation or clearing MUST be an explicit operation, audited without recording the value. Logs, errors, configuration exports, and job results MUST redact configuration secrets; this MUST NOT alter DNS record RDATA in zone exports.
**SEC-012 [T]:** Cache-miss resolution dispatched by UDP MUST share a process-wide concurrency budget across every configured UDP bind address; adding listeners MUST NOT multiply the budget. Saturated UDP listeners MUST drop new asynchronous cache misses without dispatching upstream work, and released permits MUST allow subsequent queries to recover. Synchronous cache hits and authoritative fast-path responses remain outside this asynchronous-work budget.
**SEC-013 [T]:** Accepted DNS/TCP and DNS-over-TLS connections MUST also share a process-wide admission budget across all configured stream listeners. The aggregate ceiling MUST be at least the sum of the existing single-listener limits (512 TCP plus 256 DoT); listeners MUST reject excess connections promptly and release capacity when a connection ends or a TLS handshake times out.
**SEC-014 [T]:** The Unix control socket MUST enforce its command-line byte limit while reading, before unbounded allocation is possible. An over-limit line MUST be rejected and the connection closed; tests MUST verify the exact-limit boundary and that oversized input consumes no more than the configured limit plus one byte.\
**SEC-015 [T]:** Sign-in through an OpenID Connect provider MUST use the authorization code flow with PKCE, and MUST verify the signature, issuer, audience, expiry, and nonce of the ID token before a session exists. Sessions MUST be stored only as hashes, MUST expire, and MUST be revocable at once on every server that shares the database. A person MUST hold only the roles that the configuration gives to their groups, on the whole server or on named zones; a caller limited to zones MUST be refused everything else, without learning whether it exists. Sign-in, sign-out, and revocation MUST be audited.

The baseline has one administrator token. Scoped tokens, multi-user identity, single sign-on, and role separation by zone exist as SEC-015 defines them. Tenant isolation beyond zones, delegation of roles by users, and user accounts stored by the server MUST remain marked future until an explicit authorization model, migration, UI, CLI, MCP, and negative authorization suite exist.

## 10. Statistics, health, and audit data

**OPS-001 [T]:** Metrics MUST expose documented units and bounded-cardinality counters/histograms for transport, response code, resolver/authoritative path, cache outcome, upstream errors, and DNSSEC state.\
**OPS-002 [T]:** Metrics MUST NOT label arbitrary QNAMEs, RDATA, tokens, or user-controlled values. Query-level logging MUST be opt-in, access-controlled, redacted, and have a documented retention policy.\
**OPS-003 [T]:** Zone status MUST expose active state, serial, last successful load/change, and last load error without exposing credentials.\
**OPS-004 [T]:** Dashboard statistics MUST be reconcilable with source counters over a fixed test interval and define reset/restart semantics.\
**OPS-005 [T]:** Audit history MUST be append-only through management APIs. Tamper evidence or external immutable export is required before claiming high-assurance auditability.

## 11. Performance, availability, and resource envelopes

No throughput or latency target is invented in this revision. A deployment profile is not production-ready until its owner approves measurable values for supported zones, RR count, query mix, concurrency, throughput, p50/p95/p99 latency, memory, CPU, availability, RPO, and RTO.

**PERF-001 [T]:** Every benchmark result MUST identify a clean Git commit, binary SHA-256, toolchain, feature flags, lockfile hash, OS/kernel, CPU/memory limits, image digest, config hash, dataset/query-corpus hash, harness version, warm-up, duration, concurrency, repetitions, and run order.\
**PERF-002 [T]:** Raw results MUST be retained, including failed runs. Reports MUST include throughput, p50/p95/p99 latency, loss/errors/timeouts, CPU, and peak RSS.\
**PERF-003 [T]:** Comparisons MUST use the same pinned runner and configuration with interleaved candidate/baseline order and enough repeats to quantify runner variance.\
**PERF-004 [T]:** Heavy performance runs MUST use a dedicated runner, not a developer laptop.\
**PERF-005 [A]:** Regression thresholds MUST be set only after measured baseline variance and approved deployment SLOs exist.
**PERF-006 [T]:** Every candidate build hash used for acceptance or release MUST have a benchmark manifest keyed to its Git commit and binary SHA-256. Each release candidate MUST run the full required workload classes; every other candidate MUST at least run the deterministic smoke profile. A missing or mismatched manifest blocks performance claims for that build.

Required workload classes: authoritative UDP, authoritative TCP, recursive warm cache, recursive cold cache, forwarding, and mixed workload. Optional feature profiles MUST be included when the feature changes the hot path. A number without its evidence manifest MUST NOT appear as a release performance claim.

## 12. Standards and conformance baseline

The compliance ledger MUST map each implemented requirement to the RFC section(s), test IDs, status, known limits, and last verified commit. “Partial” MUST state exactly which behaviors are implemented and which are not. The baseline sources include:

- Authoritative operations and encrypted transports when enabled: [RFC 1995](https://www.rfc-editor.org/rfc/rfc1995), [RFC 1996](https://www.rfc-editor.org/rfc/rfc1996), [RFC 2136](https://www.rfc-editor.org/rfc/rfc2136), [RFC 2845](https://www.rfc-editor.org/rfc/rfc2845), [RFC 5936](https://www.rfc-editor.org/rfc/rfc5936), [RFC 7858](https://www.rfc-editor.org/rfc/rfc7858), [RFC 8484](https://www.rfc-editor.org/rfc/rfc8484), [RFC 8945](https://www.rfc-editor.org/rfc/rfc8945), [RFC 9103](https://www.rfc-editor.org/rfc/rfc9103), [RFC 9250](https://www.rfc-editor.org/rfc/rfc9250).
- IDNA profile: [RFC 5890](https://www.rfc-editor.org/rfc/rfc5890), [RFC 5891](https://www.rfc-editor.org/rfc/rfc5891), [RFC 5892](https://www.rfc-editor.org/rfc/rfc5892), [RFC 5893](https://www.rfc-editor.org/rfc/rfc5893).
- DNS foundations/clarifications: [RFC 1034](https://www.rfc-editor.org/rfc/rfc1034), [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035), [RFC 1982](https://www.rfc-editor.org/rfc/rfc1982), [RFC 2181](https://www.rfc-editor.org/rfc/rfc2181), [RFC 2308](https://www.rfc-editor.org/rfc/rfc2308), [RFC 4343](https://www.rfc-editor.org/rfc/rfc4343), [RFC 4592](https://www.rfc-editor.org/rfc/rfc4592), [RFC 8020](https://www.rfc-editor.org/rfc/rfc8020), [RFC 8482](https://www.rfc-editor.org/rfc/rfc8482), [RFC 9471](https://www.rfc-editor.org/rfc/rfc9471), [RFC 9499](https://www.rfc-editor.org/rfc/rfc9499), [RFC 9619](https://www.rfc-editor.org/rfc/rfc9619).
- RR formats and extensibility: [RFC 1183](https://www.rfc-editor.org/rfc/rfc1183), [RFC 1876](https://www.rfc-editor.org/rfc/rfc1876), [RFC 2782](https://www.rfc-editor.org/rfc/rfc2782), [RFC 3403](https://www.rfc-editor.org/rfc/rfc3403), [RFC 3596](https://www.rfc-editor.org/rfc/rfc3596), [RFC 3597](https://www.rfc-editor.org/rfc/rfc3597), [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035), [RFC 4255](https://www.rfc-editor.org/rfc/rfc4255), [RFC 4398](https://www.rfc-editor.org/rfc/rfc4398), [RFC 6672](https://www.rfc-editor.org/rfc/rfc6672), [RFC 6698](https://www.rfc-editor.org/rfc/rfc6698), [RFC 7344](https://www.rfc-editor.org/rfc/rfc7344), [RFC 7477](https://www.rfc-editor.org/rfc/rfc7477), [RFC 7553](https://www.rfc-editor.org/rfc/rfc7553), [RFC 7929](https://www.rfc-editor.org/rfc/rfc7929), [RFC 8162](https://www.rfc-editor.org/rfc/rfc8162), [RFC 8659](https://www.rfc-editor.org/rfc/rfc8659), [RFC 8976](https://www.rfc-editor.org/rfc/rfc8976), [RFC 9460](https://www.rfc-editor.org/rfc/rfc9460), and the pinned [IANA DNS Parameters registry](https://www.iana.org/assignments/dns-parameters).
- Resolver, DNSSEC, and privacy: [RFC 4033](https://www.rfc-editor.org/rfc/rfc4033), [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034), [RFC 4035](https://www.rfc-editor.org/rfc/rfc4035), [RFC 5011](https://www.rfc-editor.org/rfc/rfc5011), [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155), [RFC 6840](https://www.rfc-editor.org/rfc/rfc6840), [RFC 9364](https://www.rfc-editor.org/rfc/rfc9364), [RFC 9904](https://www.rfc-editor.org/rfc/rfc9904), [RFC 9905](https://www.rfc-editor.org/rfc/rfc9905), [RFC 6052](https://www.rfc-editor.org/rfc/rfc6052), [RFC 6147](https://www.rfc-editor.org/rfc/rfc6147), [RFC 6891](https://www.rfc-editor.org/rfc/rfc6891), [RFC 7766](https://www.rfc-editor.org/rfc/rfc7766), [RFC 7871](https://www.rfc-editor.org/rfc/rfc7871), [RFC 7873](https://www.rfc-editor.org/rfc/rfc7873), [RFC 8767](https://www.rfc-editor.org/rfc/rfc8767), [RFC 9077](https://www.rfc-editor.org/rfc/rfc9077), [RFC 9156](https://www.rfc-editor.org/rfc/rfc9156), [RFC 9276](https://www.rfc-editor.org/rfc/rfc9276).
This list is a floor, not a complete RFC inventory. Applicability MUST be decided by behavior and role, not by matching every DNS RFC title. Current gaps remain governed by [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md).

## 13. Verification and release acceptance

### 13.1 Required evidence classes

| Evidence class | What it can prove | What it cannot prove alone |
|---|---|---|
| Unit/property/fuzz | Local invariants, parser bounds, state transitions | API/database behavior or external interoperability |
| API/database integration | Auth, schema, transactions, persistence, notifications | Browser usability or DNS packet correctness |
| Surface contract | CLI/MCP adapters and authenticated UI behavior | External resolver/authoritative interoperability |
| Wire integration | Actual UDP/TCP/TLS/HTTPS/QUIC behavior for exercised cases | Untested RFC behavior or production availability |
| External interoperability | Behavior against pinned independent implementations/zones | General certification or production SLO |
| Production observation | Behavior under a declared deployed profile | Untested environments/configurations |

### 13.2 B0 acceptance sequence

**VER-001 [T]:** A disposable authenticated end-to-end run MUST enter the configured bearer token through the real UI auth gate, verify authenticated API access and logout behavior, create a unique inactive zone, add apex NS records, activate it, create/read/filter/update/deactivate/reactivate/delete multiple record types, test invalid input, and prove database/catalog/wire effects.\
**VER-002 [T]:** The same fixture MUST execute through REST, CLI, and MCP and yield equivalent normalized outcomes.\
**VER-003 [T]:** Cleanup MUST run even on failure, and the test MUST verify that no fixture remains in PostgreSQL or the authoritative catalog.\
**VER-004 [T]:** Tests MUST include negative and boundary cases plus a break test for every new validation/security rule.\
**VER-005 [I]:** A release evidence index MUST map every requirement ID to its NEED/STD source, applicable RFC section(s) or reasoned non-applicability, implementation location, candidate commit/build identity, test or inspection artifact, environment, result, and open defect/waiver. It MUST also expose source obligations with no allocated requirement and requirements with no source.\
**VER-006 [I]:** A release MUST contain no unapproved waiver. A waiver MUST identify the requirement, reason, risk/impact, compensating control, approver, expiry/review date, and affected release.
**VAL-001 [V]:** Before B0 acceptance, the product owner MUST walk through token entry/authentication, logout, inactive zone creation, apex NS setup/activation, record editing/search, and invalid-input recovery using the candidate build. Export/import MUST be added to the walkthrough when B1 is under acceptance. Results and accepted usability defects MUST be recorded against the build hash; a demo-only walkthrough does not satisfy live-operation scenarios.

### 13.3 Acceptance state

Each requirement is exactly one of:

- **Proposed:** wording or source decision is not approved.
- **Planned:** accepted for a named increment but not implemented.
- **Implemented-unverified:** code exists, evidence is missing or incomplete.
- **Verified:** passing evidence exists for the exact candidate commit and required environment.
- **Waived:** approved, bounded exception with recorded risk and expiry.
- **Rejected:** intentionally out of scope with rationale.

“Done,” “supported,” “compliant,” and “production-ready” MUST map to an explicit state and evidence. No requirement may silently change from one state to another.

## 14. Implementation state

Implementation state is not part of this specification. Each requirement's state (§13.3), the tests that guard it, and its open gaps are recorded in [`spec/requirements.toml`](spec/requirements.toml); `python3 scripts/requirements_gate.py check` fails when the ledger and this document disagree. The dated source inspection previously kept in this section is in git history at commit `a799252`.

## 15. Change control and unresolved decisions

**CHG-001 [I]:** Every requirement change MUST include rationale, source/driver, affected IDs, compatibility impact, and verification impact in the same change review.\
**CHG-002 [I]:** A code change that alters a requirement's acceptance behavior MUST update the requirement evidence and compliance/roadmap references in the same change set.

The following values are deliberately **TBD**. They block a production profile but not local development:

| Decision ID | Required decision | Owner / evidence needed |
|---|---|---|
| TBD-001 | Deployment profiles (target, not capacity-certified): Small (`<= 1k` zones / `<= 100k` RRs), Medium (`<= 10k` / `<= 1M`), Large (`<= 100k` / `<= 5M`) | Dedicated capacity test required before certifying a profile |
| TBD-002 | Recovery objectives (target, not recovery-certified): Single-node PostgreSQL RPO `<= 24h` / RTO `<= 30m` (`deploy/scripts/backup-postgres.sh`); HA RPO `<= 5m` / RTO `<= 5m`. Single-node restore verified automatically in CI (`tests/parity/backup-restore.mjs`) with SHA-256 fail-closed checks (`tests/deploy/test_wave2_distribution.py`) | Deployment owner approval and recorded HA/production restore drill |
| TBD-003 | Propagation bound target: p99 `<= 2s` committed DB transaction to authoritative wire on local `NOTIFY`. Single-run missed-notification recovery observations in `tests/parity/README.md` measured `718 ms` and `1,547 ms` (non-SLO, not p99 under load) | Measured DB-notification-to-wire p99 test under load |
| TBD-004 | Throughput/latency/resource budgets: `bench/reproducible` baselines remain non-SLO until a dedicated runner is pinned | Dedicated-runner baseline distribution and workload definition |
| TBD-005 | Resolved: BIND master-file import supports `$GENERATE` (cap `65,536` records per directive) and refuses `$INCLUDE` on API upload for filesystem confinement (`src/auth/zone_parser.rs`, `src/api/zone_file.rs`) | Verified by `bind_generate` and `zone_file::tests::` |
| TBD-006 | Resolved: IDNA profile enforces RFC 5891 / UTS #46 STD3 checks on `xn--` labels, stores lowercase ASCII in PostgreSQL, and preserves case/raw octets in zone files and wire (`src/protocol/idna_profile.rs`, `src/protocol/name.rs`) | Verified by `idna_profile` and RFC 4343 interop suites |
| TBD-007 | Resolved: multi-user access through an identity provider, with roles on the server or on zones (`SEC-015`) | Authorization matrix in `docs/api.md`; negative suite in `tests/api_http.rs` |
| TBD-008 | Resolved: import limits (`10,000` records, `8 MiB` preview, `1 MiB` export HTTP 413), job retention (`7` days), and explicit `1 MiB` MCP inline tool result cap | `src/api/imports.rs`, `src/api/jobs.rs`, `mcp/rdns_mcp.py` (`73/73` unit tests) |
| TBD-009 | Usability acceptance target: `0` critical errors across 5 core operator tasks (create zone, add record, import preview/apply, DNSSEC rollover, backup/restore) | Product owner walkthrough and recorded task outcomes |

Until TBD-001 through TBD-004 have measured production-profile evidence, rDNS MUST NOT claim capacity-certified or recovery-certified status for that profile.
