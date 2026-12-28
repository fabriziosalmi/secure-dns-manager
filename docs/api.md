---
description: "REST API reference: authentication, routes, pagination, ETags, retries, imports, status codes and error codes."
---

# Management API

The REST API is the canonical control-plane contract for the web UI, `rdns-admin`, and the MCP server. It is served by the `rdns` process when PostgreSQL authoritative mode and `[api].enabled = true` are configured.

## Authentication

All management routes, including readiness health, require the header below. The only routes without it are the three that a person signs in with ([Sign-in with an identity provider](#sign-in-with-an-identity-provider-sec-015)).

```http
Authorization: Bearer <RDNS_API_TOKEN>
```

The token comes from the environment variable named by `[api].token_env` and must be at least 32 bytes. Additional principals configured under `[[api.tokens]]` also accept optional `expires_at_unix` (Unix timestamp seconds; expired tokens return `401`), `revoked` (boolean; revoked tokens return `401`), and `zones` (allowlist of zone names; when non-empty, access is restricted to `/api/v1/zones/{zone}...`, `/api/v1/secondary-zones/{zone}...`, and metadata endpoints `/health`, `/capabilities`, `/openapi.json`, returning `403` otherwise). The default listener is `127.0.0.1:8080`; use a trusted HTTPS reverse proxy for remote access. The API has no TLS, so `rdns` refuses to start with a non-loopback `[api].address` unless `[api].allow_plain_http_network = true` records that deployment policy restricts that network, as `deploy/rdns.toml` does for the compose network. CORS is not enabled. The API accepts JSON and returns every error as JSON with a stable `code` and a `request_id` (see [Errors](#errors)). It does not return SQL details to clients.

The HTTP API enforces a 1 MiB request-body limit. Larger requests return `413 Payload Too Large` (code `payload_too_large`) before handler validation or database writes.

The listener speaks HTTP/1.1 and bounds slow and idle clients. A request head must arrive in full within 10 seconds of the connection opening or of the previous response, so a kept-alive connection that stays idle for 10 seconds is closed too; a connection whose head does not arrive in time is closed without a response. The body of an authenticated request must arrive in full within 30 seconds of its head; otherwise the API answers `408 Request Timeout` with code `invalid_body` and closes the connection. The body of a request without a valid token is never read. The listener holds at most 256 connections at once; a connection beyond that is closed as soon as it is accepted, without a response. These limits are fixed values, like the body and in-flight limits.

On process shutdown, the API, TCP DNS, DNS-over-TLS, metrics, and control listeners stop accepting new requests; UDP listeners stop receiving new datagrams. All of them drain in-flight work for up to 10 seconds total. If work remains after that shared deadline, the server logs the timeout and aborts the affected listener tasks.

## Routes

| Method | Path | Result |
|---|---|---|
| `GET` | `/api/v1/auth/methods` | No authentication. The identity provider that people can sign in with (`oidc.display_name`), or `oidc: null` |
| `POST` | `/api/v1/auth/oidc/start` | No authentication. The provider's URL to open, for the `state`, `nonce` and PKCE `code_challenge` that the browser made |
| `POST` | `/api/v1/auth/oidc/complete` | No authentication. Redeem the provider's code for a session token (`201`) |
| `GET` | `/api/v1/auth/session` | Who the caller is and its roles, for a configured token or a session |
| `DELETE` | `/api/v1/auth/session` | Sign out: end the caller's own session |
| `GET` | `/api/v1/auth/sessions` | The open sign-in sessions, newest first, at most 500; never their tokens |
| `DELETE` | `/api/v1/auth/sessions/{session_id}?confirm={session_id}` | End any session (`admin` only, audited) |
| `GET` | `/api/v1/capabilities` | Server/API versions, mode, `resolution_mode` (`iterative`, `forwarder`, or `none`), and effective independent listener/upstream transport state |
| `GET` | `/api/v1/openapi.json` | The OpenAPI 3.1 document of this API |
| `GET` | `/api/v1/health` | Authenticated readiness: `status`, `process`, `database` and configured `warnings`. 200 when PostgreSQL answers; 503 with `status` and `database` set to `unavailable` when it does not. Error details are logged, not returned. |
| `GET` | `/api/v1/runtime/stats` | Point-in-time snapshot of bounded cache and UDP listener counters with process boot identity |
| `GET` | `/api/v1/stats` | Server-wide inventory and authoritative query counters |
| `GET` | `/api/v1/zones/{zone}/stats` | Inventory and authoritative query counters for one zone |
| `POST` | `/api/v1/cache/flush` | Flush the entire recursive cache (`{}`) or one canonical DNS name (`{"name":"..."}`); requires `admin` role and writes a transactional `cache.flush` audit event |
| `POST` | `/api/v1/diagnostics/query` | Run a controlled DNS diagnostic query against the local server engine (`name`, optional `rtype`, optional `dnssec_ok`); allowed for `readonly` and `admin`, never queries arbitrary caller-supplied targets |
| `GET` | `/api/v1/audit` | Paginated append-only management audit events (reverse chronological order, filterable by `zone`, `actor`, `action`) with SHA-256 chain hashes (`prev_hash`, `event_hash`) |
| `GET` | `/api/v1/audit/verify` | Verify the SHA-256 cryptographic hash chain across all chained audit events (`valid`, `checked_events`, `first_broken_id`, `head_hash`) |
| `GET` | `/api/v1/zones` | One page of zones, active and inactive (see Pagination) |
| `POST` | `/api/v1/zones` | Create a zone |
| `GET` | `/api/v1/zones/{zone}` | Read a zone |
| `GET` | `/api/v1/zones/{zone}/export` | Export one consistent, versioned JSON zone snapshot |
| `GET` | `/api/v1/zones/{zone}/dnssec` | Online signing state, public keys with their states, exported DS records and the next steps of key rollovers |
| `POST` | `/api/v1/zones/{zone}/dnssec/actions` | Sign the zone again (`resign`), or take one step of a key or algorithm rollover ([the actions and their order](operations.md#changing-dnssec-keys)). `keep_key_tag` is for `finish_ksk_rollover`, `algorithm` for `start_algorithm_rollover`; `force: true` skips the waits |
| `GET` | `/api/v1/zones/{zone}/transfers` | Transfer ACLs, NOTIFY targets, TSIG key names (never secrets) and IXFR journal status |
| `POST` | `/api/v1/zones/{zone}/transfers/notify` | Send NOTIFY for the zone to its configured secondaries |
| `GET` | `/api/v1/secondary-zones` | Configured secondary zones and their synchronization status |
| `POST` | `/api/v1/secondary-zones/{zone}/refresh` | Refresh a secondary zone from its primaries now |
| `POST` | `/api/v1/imports/convert` | Side-effect-free conversion of a [BIND zone file](#bind-zone-file-import) to the JSON import document |
| `POST` | `/api/v1/imports/validate?mode=create\|replace` | Side-effect-free canonical JSON import validation and diff |
| `POST` | `/api/v1/imports?mode=create\|replace[&async=true]` | Apply a previously reviewed, revision-bound import plan synchronously (`200`/`201`) or as an asynchronous job (`202 Accepted`) |
| `GET` | `/api/v1/jobs` | List asynchronous jobs (optional `state` filter and `limit`), with explicit retention window (`retention_days`) |
| `GET` | `/api/v1/jobs/{job_id}` | Inspect one asynchronous job's state, timestamps, bounded `0..=100` progress, result, or safe terminal error |
| `DELETE` | `/api/v1/jobs/{job_id}` | Request cancellation of an asynchronous job (`admin` only, audited); preserves `succeeded` if already committed |
| `GET` | `/api/v1/settings` | Read the schema-driven server settings catalog (type, units, range, default, effective value/source, mutability, reload behavior; secrets redacted to status/source only) |
| `PATCH` | `/api/v1/settings` | Update runtime-mutable settings or explicitly rotate/clear mutable secrets (`admin` only, audited, returns effective post-update state and `ETag`) |
| `GET` | `/api/v1/forward-zones` | List the forward zones in force, from the configuration file and from the database, with the collection `ETag` |
| `PUT` | `/api/v1/forward-zones/{zone}` | Create or replace a stored forward zone (`admin` only, audited, `If-Match` required, in force at once without a restart) |
| `DELETE` | `/api/v1/forward-zones/{zone}?confirm={zone}` | Delete a stored forward zone (`admin` only, audited, `If-Match` required) |
| `PATCH` | `/api/v1/zones/{zone}` | Change SOA fields or active state |
| `DELETE` | `/api/v1/zones/{zone}?confirm={zone}` | Delete zone and its records (requires exact-target confirmation) |
| `GET` | `/api/v1/zones/{zone}/records` | One page of a zone's records (see Pagination) |
| `POST` | `/api/v1/zones/{zone}/records` | Create a record |
| `GET` | `/api/v1/zones/{zone}/records/{id}` | Read one record |
| `PUT` | `/api/v1/zones/{zone}/records/{id}` | Replace the supplied record fields |
| `DELETE` | `/api/v1/zones/{zone}/records/{id}?confirm={id}` | Delete a record (requires exact-target confirmation) |

`GET /api/v1/capabilities` requires the bearer token. Each listener and upstream direction reports implementation status (`implemented`, `partially_supported`, or `unsupported`) separately from runtime state (`enabled` or `disabled`). This keeps listener and upstream roles explicit across UDP, TCP, DoT, DoH, and DoQ. Configured listener addresses and effective resource limits are returned; certificate paths and credentials are never returned. See the reviewed [MGMT-001 OpenAPI fragment](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-001-capabilities.openapi.json).

Zone names in paths may omit the trailing dot. Zone names, record owners and the two names of the SOA are stored in lowercase dotted form. Domain names in RDATA keep the letter case you send; DNS compares them without case. Record owners must be within the selected zone. `SOA` values are stored on the zone, not as ordinary records. Each zone object, including every item listed by `GET /zones`, includes a monotonic `revision` and its strong opaque `etag`; individual zone responses also send the same value in the `ETag` header. `GET /zones/{zone}/records` sends the parent zone ETag in its response header.

Every write to an existing zone, including record create/update/delete and zone update/delete, MUST send the exact current ETag in `If-Match`. Destructive single-target deletes (`DELETE /api/v1/zones/{zone}` and `DELETE /api/v1/zones/{zone}/records/{id}`) additionally require the `confirm` query parameter matching the exact target (canonical zone name or decimal record id). A missing or empty `confirm` returns `428 confirmation_required`; a mismatched target returns `400 confirmation_mismatch`. Missing preconditions return `428`; stale or weak ETags return `412` without changing data or the SOA serial. Successful writes return the new ETag. A true no-op returns the current ETag and does not increment the management revision or SOA serial. New-zone creation returns revision 1 and its initial ETag.

### Pagination

`GET /api/v1/zones` and `GET /api/v1/zones/{zone}/records` return one page as `{"items": [...], "next_cursor": "..." | null}`, in the order chosen by `sort`. Each sort value names a total order, so pages never repeat or skip an item of an unchanged collection:

| `sort` | Route | Order |
|---|---|---|
| `name` (default) | records | owner name, type, RDATA, id |
| `type` | records | type, owner name, RDATA, id |
| `ttl` | records | TTL, owner name, type, RDATA, id |
| `active` | records | active (`false` before `true`), owner name, type, RDATA, id |
| `name` (default) | zones | name |
| `active` | zones | active (`false` before `true`), name |

A leading `-` (`-name`, `-type`, `-ttl`, `-active`) sorts descending: every component of the order is reversed, so `-ttl` is the `ttl` listing read backwards: the highest TTL first and, among equal TTLs, the last owner name, type, RDATA and id first. Text compares bytewise (PostgreSQL `COLLATE "C"`), whatever the database collation, so `0` sorts before `_` and `B` before `a`. Any other `sort` value, blank included, returns `400` with `"field": "sort"`.

| Parameter | Routes | Meaning |
|---|---|---|
| `limit` | both | Items per page, 1 to 1000; default 100 |
| `cursor` | both | The `next_cursor` of the previous page, unchanged |
| `sort` | both | One of the values above; default `name` |
| `q` | both | Printable ASCII, at most 253 characters, matched as a case-insensitive substring of the zone name (zones) or of the owner name, type, class or RDATA (records). Blank means no filter. |
| `active` | both | `true` or `false` |
| `type`, `class` | records | Exact mnemonic match, case-insensitive input, such as `TXT` or `IN` |

`next_cursor` is `null` on the last page; a collection that ends exactly on a page boundary has no empty trailing page. A cursor is opaque and valid only for the same route, zone, sort and filters; `limit` may change between pages. Any other cursor (including one issued by an earlier version of the API), an unknown parameter, or a value out of range returns `400`. A record cursor names the last record of its page by id and is bound to the zone revision, so its length does not depend on the record's data. A record cursor is bound to the zone revision of its first page: if the zone changes before the next page is read, the API returns `412` and the listing starts again from the first page, so a complete listing never mixes two revisions. Every records page sends the zone ETag. Zone listings are not bound to a revision: a zone created or deleted while paging may or may not appear.

### Retries

Reads (`GET`) and import previews (`POST /api/v1/imports/validate`) are idempotent and may be retried. The web UI, `rdns-admin` and the MCP adapter never retry a write on their own. An admin write may carry an `Idempotency-Key` header of 1 to 128 visible ASCII characters: the server keeps the response for 24 hours and replays it for the same key and payload, and the same key with a different payload returns `409 idempotency_key_conflict`. The header has no effect on `readonly` requests. Every write is also conditional: writes to an existing zone carry `If-Match`, a create import carries `If-None-Match: *`, and zone creation fails on an existing name. Replaying a write that was already applied therefore returns `412`, `409` or `404` and changes nothing. After an unknown outcome, such as a timeout or a dropped connection, read the zone again and decide from its current state.

`GET /api/v1/zones/{zone}/export` returns the `secure-dns-manager.zone-export` version 1 JSON document used by the UI export. Zone metadata and all records, including inactive records, are read in one PostgreSQL repeatable-read snapshot. Records are ordered by case-folded owner, owner, type, class, TTL, RDATA, then active state. The response carries the snapshot revision in `ETag`; the document omits database IDs, revisions, ETags, and secrets. Exports larger than 1 MiB return `413` without returning a partial document. The schema is documented in [the MGMT-016 OpenAPI fragment](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-016-zone-export.openapi.json).

## Canonical JSON import

The import routes accept only the version 1 `secure-dns-manager.zone-export` JSON document; a [BIND zone file](#bind-zone-file-import) is converted to it first. Unknown fields, unsupported types, invalid RDATA, duplicate records (the same owner, type, class, canonical RDATA and active state), and over-limit documents fail validation; records are never silently skipped. A zone may hold an active and an inactive copy of one record, as the record API allows; the export carries both and they import as two records. The request body is limited to 1 MiB, record count to 10,000, RRsets to 1,000 records, and a rendered preview to 8 MiB.

Call `POST /api/v1/imports/validate?mode=create` to preview creation of a new zone or `...?mode=replace` to preview synchronizing an existing zone. Validation reads a consistent PostgreSQL snapshot and performs no writes. The response includes all record creates/updates/deletes, SOA changes, warnings, conflicts, the target's base ETag, effective SOA serial, and a `plan_hash`.

Applying the reviewed plan requires posting the same document and mode to `/api/v1/imports`. For `create`, send `If-None-Match: *`; the server rejects a name that already exists. For `replace`, send `If-Match` with the exact `base_etag` from the preview. Both modes must include `X-Import-Plan` with the preview's `plan_hash` and `X-Import-Preview-Id` with the preview's `preview_id`. A preview ID can be used once and expires after 15 minutes; an unknown, used or expired ID returns `412`. The server locks and rereads the zone, recomputes the plan, and rejects stale revisions or changed plans before any write. Apply is atomic per zone. A no-op preserves the revision and serial. Creation preserves the source SOA serial; a changed replacement advances the local serial once under RFC 1982, while the preview shows the source and effective serial. Replacing a zone is a destructive synchronize operation: records absent from the document are deleted. Within one owner, type, class and canonical RDATA, a document record first matches a stored record in the same active state (unchanged, or a TTL update); a document record left without one takes a remaining stored record of the other state, which is an update of its state, or is created; every stored record left over is deleted. The preview and the apply compute this one plan.

The import OpenAPI fragment is [MGMT-013/014](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/mgmt-013-014-import.openapi.json).

## BIND zone file import

`POST /api/v1/imports/convert` takes the text of a zone file and the name of its zone, and returns the JSON import document. It stores nothing. Send the document to `/api/v1/imports/validate` and `/api/v1/imports` as above; the Import page does these steps for you.

```json
{ "zone": "example.com", "zone_file": "$TTL 1h\n@ IN SOA ns1 hostmaster 1 1h 15m 1w 5m\n@ NS ns1\nns1 A 192.0.2.1\n" }
```

```sh
rdns-admin zones import convert db.example.com --zone example.com > example.com.json
rdns-admin zones import validate example.com.json
```

The supported grammar:

| Input | Handling |
| --- | --- |
| `$ORIGIN`, `$TTL`, `@`, relative names | Supported. The document has absolute names. |
| Omitted owner, class or TTL | Supported. Without `$TTL`, a record takes the last TTL written before it. If the SOA record comes before any TTL, its minimum is the default for the file. BIND does the same. |
| TTL units (`1h30m`), parentheses, comments, quoted strings, `\.` and `\DDD` escapes | Supported, also in record names. A quoted string can span lines. Comments are not kept. |
| RFC 3597 `TYPEnnn`, `CLASS1` and `\# length hex` | Supported. Types without a text form here, such as APL, need `\# length hex`; their IANA names are known, also in NSEC records. |
| `$GENERATE` | Supported with a hard cap of 65,536 generated records per directive (`start-stop[/step]`, `$$`, `${offset[,width[,base]]}` with `d`, `o`, `x`, `X`, `n`, `N`). |
| `$INCLUDE` and other directives | Refused. Expand them first with `named-compilezone -o flat.zone example.com db.example.com`. |
| Classes other than `IN`, types the server cannot store, names outside the zone | Refused |
| Two identical records, or different TTLs in one RRset | Refused. BIND accepts both, and `named-compilezone` writes them out merged. |

Nothing is skipped: the first problem refuses the file, and `params.line` names the line on which the record starts. The request body is limited to 1 MiB, in which JSON writes each line break and quotation mark as two bytes, and a file to 10,000 records.

All records, and the zone itself, are imported as active, so the file needs an NS record at the zone apex. A signed zone file is imported with its `RRSIG`, `NSEC` and `DNSKEY` records as they are, and nothing renews those signatures: import the unsigned file.

When a zone update changes SOA fields but omits `soa_serial`, the API advances the current serial by one using RFC 1982 arithmetic. An explicitly supplied serial is accepted only when it is newer than the current serial under RFC 1982. The UI omits an unchanged serial, so routine SOA edits use the automatic policy while an operator can still request an explicit newer serial.

## Create a zone

Required JSON fields are `name`, `soa_mname`, and `soa_rname`; other fields have the defaults shown below.

```json
{
  "name": "example.com.",
  "soa_mname": "ns1.example.com.",
  "soa_rname": "hostmaster.example.com.",
  "soa_serial": 1,
  "soa_refresh": 3600,
  "soa_retry": 900,
  "soa_expire": 604800,
  "soa_minimum": 300,
  "soa_ttl": 3600,
  "active": false
}
```

Managed zones are created as inactive drafts. Add at least one active IN NS record at the zone apex, then activate the zone. Activation fails with `409` until that requirement is met; an active zone cannot lose its last active apex NS record until it is deactivated.

## Supported database record types

The UI/API list is maintained in [`recordTypes.ts`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/ui/src/lib/recordTypes.ts). It includes native presentation support for common address, delegation, mail, service, HINFO, DNAME, NAPTR, CERT, CDS, CDNSKEY, OPENPGPKEY, ZONEMD, NSEC, URI, SSHFP, TLSA, SMIMEA, CAA, DNSSEC, NSEC3, NSEC3PARAM, SVCB, and HTTPS records. NAPTR uses the numeric fields and three quoted character strings specified by [RFC 3403](https://www.rfc-editor.org/rfc/rfc3403.html). CERT uses the certificate type, key tag, numeric DNSSEC algorithm, and Base64 certificate or CRL presentation defined by [RFC 4398](https://www.rfc-editor.org/rfc/rfc4398.html); RFC 3597 wire-form CERT input remains readable and editable. CDS and CDNSKEY use their DS and DNSKEY presentation fields, including the exact [RFC 8078](https://www.rfc-editor.org/rfc/rfc8078.html) delete signals `0 0 0 0` and `0 3 0 0`; the server publishes these records but does not contact or modify a parent zone. [RFC 9615](https://www.rfc-editor.org/rfc/rfc9615.html) authenticated bootstrapping signals are not implemented. OPENPGPKEY is the single Base64 presentation of the raw transferable public key described by [experimental RFC 7929](https://www.rfc-editor.org/rfc/rfc7929.html); RFC 3597 wire-form rows are hydrated into that editor. The application checks Base64 encoding but does not parse OpenPGP packets or confirm that the input contains public key material, so operators must provide public key exports only. URI uses priority, weight, and a quoted absolute URI target as defined by [RFC 7553](https://www.rfc-editor.org/rfc/rfc7553.html); RFC 3597 wire-form rows are hydrated into the structured editor. ZONEMD uses the [RFC 8976](https://www.rfc-editor.org/rfc/rfc8976.html) presentation fields (serial, scheme, hash algorithm, and hexadecimal digest) and hydrates legacy RFC 3597 wire rows. SHA-384 (algorithm 1) must be 48 octets, SHA-512 (algorithm 2) 64 octets, and other algorithms at least 12 octets. This management path stores and serves the supplied digest; it does not calculate or verify the digest against the zone contents. NSEC uses the [RFC 4034](https://www.rfc-editor.org/rfc/rfc4034.html) presentation format (next domain and RR type bitmap) and hydrates legacy RFC 3597 wire rows. Its editor manages the record data; it does not generate or maintain a complete zone-wide NSEC chain. NSEC3 uses the [RFC 5155](https://www.rfc-editor.org/rfc/rfc5155.html) presentation format (algorithm, flags, iterations, salt, next hash, and type bitmap) and hydrates legacy RFC 3597 wire rows. SHA-1 hashes must decode to 20 octets. RFC 9276 requires zero iterations for publishing due to resolver CPU and denial-of-service costs; an empty salt is recommended. This editor manages individual records and does not generate or sign a complete NSEC3 chain. Numeric `TYPE####` values use RFC 3597 opaque RDATA, for codes 1-127 and 256-65534; query/meta types (128-255), OPT/41, 0 and 65535 are rejected. This blocks numeric aliases for OPT, TKEY, TSIG, IXFR, AXFR, MAILB, MAILA, and ANY. The PostgreSQL loader preserves accepted opaque payloads by their wire code. Managed zones use class `IN`; `CH` and `HS` are rejected until zones are class-scoped end-to-end. Domain targets in `NS`, `CNAME`, `PTR`, `DNAME`, `MX`, and `SRV` RDATA must be fully qualified and end with a dot; NAPTR replacement names must also be fully qualified. SVCB/HTTPS targets accept a fully qualified name or `.`. This is an explicit supported subset, not every type in the IANA registry. Stored DNSSEC records do not establish a signed-zone lifecycle; see the [conformance ledger](RFC_COMPLIANCE.md).

Record creation accepts `active`; it defaults to `true`. REST, UI, CLI, and MCP expose the same choice.

Examples:

```json
{"name":"www.example.com.","rtype":"A","rclass":"IN","ttl":300,"rdata":"192.0.2.10","active":true}
{"name":"example.com.","rtype":"MX","rclass":"IN","ttl":300,"rdata":"10 mail.example.com.","active":true}
{"name":"example.com.","rtype":"TXT","rclass":"IN","ttl":300,"rdata":"\"v=spf1 mx -all\"","active":true}
{"name":"sel._domainkey.example.com.","rtype":"TXT","rclass":"IN","ttl":300,"rdata":"\"v=DKIM1; k=rsa; p=MIIB...\" \"...rest of the key\"","active":true}
{"name":"example.com.","rtype":"DNSKEY","rclass":"IN","ttl":300,"rdata":"257 3 15 AQID","active":true}
{"name":"example.com.","rtype":"TYPE65400","rclass":"IN","ttl":300,"rdata":"\\# 3 010203","active":true}
```

TXT RDATA is one or more [RFC 1035](https://www.rfc-editor.org/rfc/rfc1035.html#section-3.3.14) character-strings of at most 255 octets each, written as quoted strings separated by spaces, with the [§5.1](https://www.rfc-editor.org/rfc/rfc1035.html#section-5.1) escapes `\"`, `\\` and `\DDD`. A value longer than 255 octets, such as a DKIM key, is split into several strings; SPF and DKIM verifiers join them without spaces. A single word without spaces or escapes may be sent unquoted. Unquoted text with several words is rejected because it is ambiguous: a zone file reads `v=spf1 mx -all` as three strings, while earlier API versions stored it as one. The API stores and returns the canonical form: every string quoted, one space between strings, printable ASCII as is except `"` and `\`, and every other octet as `\DDD`. Rows stored before this rule (for example unquoted text) keep the one string they were served as, and are returned, exported and accepted back in the canonical form of that string. RFC 3597 `\#` input is stored as given. The zone-file parser, the API and the PostgreSQL loader share one parser: text the API accepts gives the same wire RDATA on all three paths.

Active CNAME records cannot coexist with other active record types at the same owner. Record changes and deletes advance the 32-bit SOA serial, then commit transactionally. PostgreSQL notifications trigger immediate catalog reloads; after listener subscription/reconnection and every five seconds, the server also reconciles persisted zone revisions. On a local or LAN database, a committed change reaches DNS answers within 2 seconds, and within 1 second at the 95th percentile; the API test suite measures this over 10 consecutive changes.

## Status codes

- `200`: read or update completed.
- `201`: zone or record created.
- `202`: asynchronous import accepted; follow the `Location` header to its job.
- `204`: delete completed.
- `400`: invalid name, RDATA, TTL, SOA value, record scope, query parameter, path parameter or JSON syntax.
- `401`: missing or invalid bearer token.
- `403`: the token is `readonly` and the request writes, or the token is not scoped to this zone.
- `404`: zone, record or route not found.
- `405`: the route does not accept the method.
- `409`: duplicate zone or record, invalid activation/serving state, RRset/CNAME conflict, or an import mode that conflicts with zone existence or serving constraints.
- `408`: the body of an authenticated request did not arrive in full within 30 seconds.
- `412`: stale or weak `If-Match` ETag, a changed import plan, an unknown, used or expired import preview ID, or a record listing whose zone changed between pages.
- `413`: request, import, import preview, or zone export exceeds its documented byte/record limit.
- `415`: a JSON body without `Content-Type: application/json`.
- `422`: a well-formed JSON body with an unknown field, a missing field or a value of the wrong type.
- `428`: missing `If-Match` for a write to an existing zone, `If-None-Match: *` for a create import, or `X-Import-Plan` or `X-Import-Preview-Id` for an import.
- `500`: the operation failed on the server, such as a database failure.
- `503`: the API is at its in-flight request limit, or (`GET /health` only) the database does not answer.

## Errors

Every error response, from a handler, an authentication check, the request-body limit or deadline, the in-flight limit or a body, path or query the API cannot read, has the same JSON body:

```json
{"error": "record owner must be inside the selected zone", "code": "name_outside_zone", "field": "name", "request_id": "6f1c0e5d2b9a47e1a3c4d5e6f7a8b9c0"}
```

| Key | Always | Meaning |
|---|---|---|
| `error` | yes | Human message in English. Its wording may change; do not parse it. |
| `code` | yes | Stable machine-readable code from the table below. A code keeps its meaning; a new failure kind gets a new code. |
| `field` | no | The request field (`name`, `rdata`, `soa_ttl`), JSON path (`zone.soa.mname`), query parameter (`limit`, `q`, `type`) or path parameter (`record_id`) the error is about. |
| `params` | no | Server values the message depends on, as structured data: a limit (`min`, `max`, `max_bytes`, `max_length`), the label that failed (`label`), the accepted values (`allowed`), the header that is required (`header`), the import record number (`record`, 1-based, with the field it named as `record_field`), an owner name (`owner`), or the DNS parser's diagnostic for RDATA (`detail`). |
| `request_id` | yes | The ID of the request, also sent in the `X-Request-Id` response header. |

A client translates an error by its `code`, filling in `params`; it falls back to `error` only for a code it does not know. Values that come from the server (a limit, a label, an owner name) are never part of the translatable text: they are `params`. The RDATA `detail` is the DNS presentation-format parser's own diagnostic; it is protocol text and is not translated. An error about a record of an import document keeps the record's code and adds `params.record`, with `field` set to `records`.

Error bodies never contain SQL, database messages, connection strings, credentials, stack traces or secret values. A database or other internal failure returns `500` with code `internal` and the message `internal server error`; the server logs it at error level with the same `request_id` and a coarse cause (for a database error, its kind and SQLSTATE code, never its text).

### Request IDs

Every API request gets one ID. A client may send its own in `X-Request-Id`: it is reused when it is 1 to 64 characters of ASCII letters, digits, `-`, `_`, `.` or `:`; any other value, or none, is replaced by 32 random hexadecimal digits. Every response, success or error, carries the ID in the `X-Request-Id` header, and every error body carries it as `request_id`. The web UI shows it with server errors, and `rdns-admin` and the MCP adapter print it, so an operator can quote it and find the matching server log line.

### Error codes

Status is the HTTP status the code is returned with.

<!-- error-codes:start -->
| Code | Status | Meaning |
|---|---|---|
| `unauthorized` | 401 | The bearer token is missing or wrong. The body is the same for every route, method and zone; only `request_id` differs. |
| `forbidden` | 403 | The authenticated principal lacks the `admin` role required for mutating operations, or is limited to zones and asked for something else. |
| `sign_in_failed` | 400 | The identity provider or this server refused the code, the PKCE verifier, the nonce or the ID token. Start the sign-in again. |
| `sign_in_not_allowed` | 403 | The identity provider knows the user, but none of the user's groups has a role in `[[api.oidc.roles]]`. |
| `oidc_not_configured` | 404 | The server has no `[api.oidc]` section. |
| `identity_provider_unavailable` | 502 | The identity provider cannot be reached or its answers cannot be used; the server log says why. |
| `session_not_found` | 404 | No open session has this ID, or the caller signed out with a configured token, which is not a session. |
| `route_not_found` | 404 | No API route has this path (answered after authentication). |
| `method_not_allowed` | 405 | The route does not accept this method; `Allow` lists the methods it does. |
| `unsupported_media_type` | 415 | A JSON body was sent without `Content-Type: application/json`. |
| `payload_too_large` | 413 | The request body exceeds 1 MiB. `params.max_bytes`. |
| `invalid_json` | 400 | The body is not syntactically valid JSON. |
| `invalid_body` | 400, 408 | The body could not be read (400), or did not arrive in full within 30 seconds (408); after a 408 the connection is closed. |
| `unknown_field` | 422 (body), 400 (query) | The request names a field or query parameter the route does not accept; `field` names it. |
| `missing_field` | 422 (body), 400 (query) | A required field or query parameter is absent; `field` names it. |
| `invalid_field_value` | 422 | A body field has the wrong JSON type or does not fit its integer type; `field` is its path. |
| `invalid_query` | 400 | A query parameter has a value of the wrong type, such as `limit=abc`; `field` names it. |
| `invalid_path_parameter` | 400 | A path parameter cannot be read or is out of range, such as a record ID that is not a positive integer; `field` names it. |
| `overloaded` | 503 | The API is serving its maximum number of requests. Retry after `Retry-After` seconds. |
| `internal` | 500 | The operation failed on the server. Quote `request_id`; the server log has the cause. |
| `empty_update` | 400 | An update names no field to change. |
| `invalid_dns_name` | 400 | A DNS name cannot be parsed, for example an invalid escape. |
| `dns_name_too_long` | 400 | A DNS name exceeds 255 octets. `params.max`. |
| `dns_label_too_long` | 400 | A DNS label exceeds 63 octets. `params.max`. |
| `dns_name_empty_label` | 400 | A DNS name contains an empty label (two dots in a row). |
| `invalid_dns_label` | 400 | A label contains an invalid escape, or a space, a control character or one of `" ; ( ) @ $` without a backslash before it; or an internationalized label is not valid IDNA2008. `params.label`. |
| `dns_label_hyphen` | 400 | An internationalized label begins or ends with a hyphen. `params.label`. |
| `root_name_not_allowed` | 400 | The root name `.` is not allowed in this field. |
| `name_outside_zone` | 400 | The record owner is not inside the zone. |
| `invalid_record_type` | 400 | The record type is not a known mnemonic or `TYPE####` code. |
| `record_type_not_storable` | 400 | Query, meta and reserved types, and SOA, cannot be stored as records. |
| `record_type_not_supported` | 400 | The record type is not supported by the PostgreSQL backend. |
| `invalid_record_class` | 400 | The record class is not a known mnemonic or `CLASS####` code. |
| `record_class_not_supported` | 400 | Managed zones support class `IN` only. |
| `value_out_of_range` | 400 | A number is outside its range, such as a negative TTL or an SOA timer above 2^32-1. `params.min`, `params.max`. |
| `soa_serial_not_newer` | 400 | The SOA serial is not newer than the current one under RFC 1982. |
| `fqdn_required` | 400 | A domain name in RDATA must be fully qualified, with a trailing dot. |
| `invalid_rdata` | 400 | The RDATA does not parse for its type. `params.detail` is the parser's diagnostic. |
| `invalid_cursor` | 400 | The cursor is not valid for this collection, sort and filters; start the listing again. |
| `invalid_sort` | 400 | The `sort` value is not one the collection accepts. `params.allowed`. |
| `invalid_search` | 400 | `q` is not printable ASCII or is longer than `params.max_length`. |
| `unsupported_import_format` | 400 | The import document is not `secure-dns-manager.zone-export` version 1. |
| `invalid_zone_file` | 400 | A line of a BIND zone file cannot be converted. `params.line`; `params.detail` is the parser's diagnostic. |
| `zone_file_without_soa` | 400 | A BIND zone file has no SOA record. |
| `invalid_forwarder` | 400 | An upstream server of a forward zone cannot be used. `field` is its path; `params.forwarder` is its number, from 1, and `params.forwarder_field` is `address`, `server_name` or `path`. |
| `invalid_timestamp` | 400 | A timestamp is not RFC 3339. |
| `duplicate_record` | 400 | An import document repeats a record with the same owner, type, class, canonical RDATA and active state. |
| `import_rrset_too_large` | 400 | An RRset of an import document exceeds the import limit. `params.max`. |
| `zone_not_found` | 404 | The zone does not exist. |
| `record_not_found` | 404 | The record does not exist in the zone. |
| `forward_zone_not_found` | 404 | No stored forward zone has this name. |
| `job_not_found` | 404 | The asynchronous job does not exist. |
| `zone_exists` | 409 | A zone with this name already exists. |
| `record_exists` | 409 | The zone already has a record with the same owner, type, class, state and canonical RDATA. |
| `zone_created_inactive` | 409 | A new zone must be created inactive, then activated. |
| `zone_requires_apex_ns` | 409 | An active zone needs at least one active IN NS record at its apex. |
| `last_apex_ns` | 409 | The last active apex NS of an active zone cannot be removed; deactivate the zone first. |
| `cname_conflict` | 409 (record write), 400 (import) | A CNAME shares its owner with other active data. `params.owner` in an import. |
| `dname_conflict` | 409 (record write), 400 (import) | Active data would exist below an active DNAME owner, or one owner would hold two DNAME records (RFC 6672 §2.4). Records that a dynamic update hid below a new DNAME can be edited in place or deleted. NSEC3 records and their RRSIGs are exempt. |
| `cds_delete_conflict` | 409 (record write), 400 (import) | A CDS or CDNSKEY delete signal (`0 0 0 0`, `0 3 0 0`) must be the only active record of its type at its name (RFC 8078 §4). `params.owner` in an import. |
| `rrset_ttl_mismatch` | 409 (record write), 400 (import) | The records of one active RRset must use the same TTL. |
| `srv_target_alias` | 409 | An SRV target in the zone is an alias. |
| `srv_target_missing_address` | 409 | An SRV target in the zone has no A or AAAA record. |
| `zone_revision_exhausted` | 409 | The zone management revision cannot advance further. |
| `zone_signing_failed` | 409 | Online DNSSEC signing refuses the zone as the change would leave it, so the change is not stored. |
| `forward_zone_from_config_file` | 409 | The forward zone is set in the configuration file only; remove it there. |
| `forward_zone_limit_exceeded` | 409 | No more forward zones can be stored. `params.max`. |
| `resolver_disabled` | 409 | This server does not run a resolver (`server.mode = "authoritative"`), so it cannot forward a zone. |
| `import_conflict` | 409 | The import cannot be applied in this mode, or it collides with existing data. |
| `precondition_required` | 428 | A required precondition header is absent. `params.header` is `If-Match`, `If-None-Match` or `X-Import-Plan`. |
| `precondition_failed` | 412 | The `If-Match` ETag is stale or weak; read the zone again. |
| `import_plan_stale` | 412 | `X-Import-Plan` no longer matches the plan the server computes; preview the import again. |
| `import_preview_invalid` | 412 | `X-Import-Preview-Id` does not match an issued preview for this plan, zone, mode, and revision. |
| `import_preview_expired` | 412 | `X-Import-Preview-Id` has expired; validate the document again. |
| `import_preview_reused` | 412 | `X-Import-Preview-Id` has already been consumed; validate the document again. |
| `listing_changed` | 412 | The zone changed while its records were listed page by page; start the listing again. |
| `import_too_many_records` | 413 | An import document has more records than allowed. `params.max`. |
| `import_preview_too_large` | 413 | An import preview exceeds its response limit. `params.max_bytes`. |
| `zone_export_too_large` | 413 | A zone export exceeds its response limit. `params.max_bytes`. |
| `confirmation_required` | 428 | Exact-target confirmation is required for destructive deletes. `field` is `confirm`. |
| `confirmation_mismatch` | 400 | The confirmation parameter does not match the target. `field` is `confirm`. |
| `rrset_limit_exceeded` | 409 | An RRset exceeds its record limit. `field` is `name`, `params.max`. |
| `zone_record_limit_exceeded` | 409 | The zone exceeds its record limit. `params.max`. |
| `database_unavailable` | 503 | The database is temporarily unavailable; retry after the indicated duration. `Retry-After`. |
| `invalid_idempotency_key` | 400 | The `Idempotency-Key` header is empty, overlong, or contains invalid characters. `field` is `Idempotency-Key`. |
| `idempotency_key_conflict` | 409 | The `Idempotency-Key` was already used with a different request payload. `field` is `Idempotency-Key`. |
| `unknown_setting` | 400 | The setting key is not defined in the server settings schema. |
| `setting_read_only` | 409 | The setting is read-only or requires a restart and cannot be modified at runtime. |
| `dnssec_step_too_early` | 409 | Caches may still need what this step of a key rollover removes. `params.not_before_unix`, `params.seconds`. |
| `dnssec_step_refused` | 409 | This step of a key rollover does not fit the state of the keys. |
<!-- error-codes:end -->

The import preview (`POST /api/v1/imports/validate`) is not an error, but its `conflicts` and `warnings` are text: `conflict_codes` and `warning_codes` give one code for each, in the same order. A conflict is `zone_exists` (create mode, the zone exists) or `zone_not_found` (replace mode, the zone does not exist); a warning is `source_serial_informational` (the document's SOA serial is shown but the server applies its own effective serial).

## CLI and MCP

The web UI pins each write to the ETag of the version the operator was shown: the record as its edit dialog or delete confirmation read it, or the zone as the page showed it (SOA edit, new record, activation, deactivation, zone delete). It never sends a newer ETag read elsewhere, and answers a `412` or a `428` by reading the zone again and showing the current values next to the draft, or the current record or zone in the confirmation, for the operator to apply or discard. Destructive single-target deletes from UI, CLI, and MCP send the `confirm` query parameter with the exact target, verified by the server. The CLI reads the target (zone name with record count, or record owner, type, TTL, and RDATA) and pins its ETag before prompting the operator (or before applying when `--yes` is given), and supports `--if-match <etag>` to pin an explicit revision. MCP returns `etag` with zone objects and record-list envelopes; callers pass it back as `if_match` for writes, and delete tools require exact confirmation parameters forwarded to the REST API. Both use the same REST preconditions and stale writes fail with `412`. A failed request reports the server message with its stable code, field and request ID: `rdns-admin` prints `rdns-admin: API returned HTTP <status>: <message> (code: <code>, field: <field>, request_id: <id>)` on stderr and exits with status 1; the MCP adapter returns the same details as a tool error. Both send the bearer token only over HTTPS, or over plain HTTP to a loopback address (`127.0.0.0/8`, `::1` or `localhost`); any other `http://` URL is refused before a request is made unless `RDNS_ALLOW_PLAIN_HTTP=1` records that the network is trusted, and a plain-HTTP request bypasses any HTTP proxy from the environment. Neither follows a redirect: a 3xx answer is reported as a failed request and the token is not sent to the new location. See [MCP setup and tools](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/mcp/README.md) and the root README for CLI examples.

## Global and per-zone statistics (`MGMT-017`)

- `GET /api/v1/stats` (`readonly` or `admin`): returns `schema_version`, process boot identity (`boot_id`, `started_at_unix_ms`, `sampled_at_unix_ms`), PostgreSQL zone/record inventory summary (`zones`), lock-free query breakdown (`queries.by_transport`, `by_rcode`, `by_path`), recursive `cache` counters, and `udp` budget counters.
- `GET /api/v1/zones/{zone}/stats` (`readonly` or `admin`): returns zone status, `revision`, `soa_serial`, `total_records`, `active_records`, `inactive_records`, `records_by_type`, and bounded authoritative runtime query counters (`total`, `noerror`, `nxdomain`, `nodata`, capped at 4,096 served zone origins). Returns `404 zone_not_found` for unknown zones.
- `GET /api/v1/runtime/stats` remains available for backward compatibility. CLI: `rdns-admin stats [--zone <zone>] [--runtime]`. MCP: `dns_get_stats`, `dns_get_zone_stats`, `dns_runtime_stats`.

## Forward zones (`MGMT-018`)

A forward zone sends every query for a domain and the names below it to servers you choose, such as the DNS servers of an Active Directory domain. `PUT /api/v1/forward-zones/corp.example` takes:

```json
{
  "transport": "dot",
  "forwarders": [{ "address": "10.0.0.10", "server_name": "dc1.corp.example" }],
  "dnssec": false
}
```

- `transport` is `plain`, `dot`, `doh` or `doq`, one per zone.
- `forwarders` lists 1 to 16 servers. `address` is an IP address, with an optional port (the default is 53, 853 or 443); `dot` and `doq` must not use port 53. `server_name`, the name in the server's TLS certificate, is required for the encrypted transports and refused for `plain`. `path` is for `doh` only and defaults to `/dns-query`.
- `dnssec` defaults to `true`. Set `false` for an unsigned private zone: its answers are then served without validation.

The rules for the collection:

- **Precedence.** A stored zone overrides the `[[resolver.forward_zones]]` entry of the same name (`overrides_config_file`). Deleting it puts the file's entry back in force. An entry that is only in the file cannot be deleted here: `409 forward_zone_from_config_file`.
- **Revision.** Every reply carries the `ETag` of the whole collection, and every write needs it in `If-Match`. A `PUT` that changes nothing keeps the revision and records no audit event.
- **Effect.** The server that takes the write applies it before it replies, without a restart, and flushes its cache, because cached answers may come from the old upstream. Other servers on the same database follow within about 10 seconds. `applied_revision` is the revision in force on the server that answers; it is behind `revision` only until the server applies the change.
- **Start-up.** The stored zones are loaded before the server answers its first query. If they cannot be read, the server does not start, so that names of a private zone are never sent to the public DNS.
- **Custom CA.** A forwarder that needs its own CA file can be set only in the configuration file. `custom_ca` says that one is in use; the file's path is not shown.
- **Limits.** At most 256 zones can be stored. The root zone is not allowed: use the global forwarders for it. A server with `server.mode = "authoritative"` refuses a `PUT` with `409 resolver_disabled`.

CLI: `rdns-admin forward-zones list`, `set` and `delete`. MCP: `dns_list_forward_zones`, `dns_set_forward_zone`, `dns_delete_forward_zone`. In the web UI: **Forward zones**.

## Sign-in with an identity provider (`SEC-015`)

People can sign in to the web UI through an OpenID Connect provider such as Keycloak, Authelia or Microsoft Entra ID, with a role taken from their groups. Two-factor authentication, password rules and account lockout stay with the provider. To set it up, see [Sign-in with an identity provider](operations.md#sign-in-with-an-identity-provider). Scripts, `rdns-admin` and the MCP server keep using configured tokens.

The flow is the authorization code flow with PKCE:

1. The browser makes `state`, `nonce` and a PKCE verifier, keeps them, and sends `state`, `nonce` and the `code_challenge` (S256) to `/auth/oidc/start`. It opens the `authorization_url` it gets.
2. The provider sends the browser back to `/login/callback` with a code. The browser checks `state`, then sends `code`, `code_verifier` and `nonce` to `/auth/oidc/complete`.
3. The server redeems the code with its client secret and verifies the ID token: signature, issuer, audience, expiry and nonce. If a group has a role, it answers `201` with `token` and `session`.

The token is a Bearer token like any other. The rules:

- **Storage.** The server stores only the SHA-256 of a token, in the PostgreSQL table `api_sessions`, so every server on the database accepts the session.
- **Lifetime.** A session ends after `session_minutes` (8 hours by default), at sign-out, or when an administrator ends it. It is not extended by use. One person has at most 16 open sessions; the oldest ends first.
- **Roles.** `[[api.oidc.roles]]` is read on every request, so a role removed from the configuration is gone after the restart. The groups are those at sign-in: a change at the provider counts from the next one.
- **Audit.** The actor is `oidc:` and the user name. Actions: `session.create`, `session.end`, `session.revoke`.
- **Limits.** A sign-in body is at most 16 KiB, and at most 8 sign-ins talk to the provider at once; beyond that the answer is `503`.

What a role reaches:

| Caller | Reads | Changes |
|---|---|---|
| `admin` on the server | Everything | Everything |
| `readonly` on the server | Everything; may also convert and validate an import and run a diagnostic query | Nothing |
| `admin` on a zone | That zone | That zone, including deleting it; creates no zone |
| `readonly` on a zone | That zone | Nothing |

Where roles overlap, the higher one counts. A zone is exactly that name: its subdomains that are zones of their own are separate. A caller that has roles only on zones can also read `/health`, `/capabilities`, `/openapi.json` and its own session, and sees only its zones in `GET /api/v1/zones`. Everything else is `403 forbidden`, whether or not it exists. The same rules hold for a `[[api.tokens]]` entry with `zones`.

CLI: `rdns-admin auth whoami`, `auth sessions` and `auth revoke`. MCP: `dns_whoami`, `dns_list_sessions`, `dns_revoke_session`. In the web UI: the sign-in page, and **Settings**, *Open sessions*.

## Encrypted transport capability and trust profile (`WIRE-003`, `WIRE-004`)

`GET /api/v1/capabilities` reports each transport independently for listener and upstream roles:

- **DoT (RFC 7858)**: listener `implemented` (multi-cert TLS SNI `sni_certs` with RFC 6125 exact and single-label wildcard matching, fallback to the default certificate, pipelined queries answered as soon as each answer is ready, session resumption, zone transfers, NOTIFY and dynamic updates under `[authoritative.transfer]`) and upstream forwarding `implemented` (`[[resolver.dot_forwarders]]`, one pipelined connection per server, replaced when it is closed, quiet for 60 seconds or dead, strict PKIX CA + SNI/SAN verification, ALPN `"dot"`, optional `ca_file`, hedged failover, no silent plaintext fallback). The listener enforces TLS 1.2/1.3 via `rustls`, advertises ALPN `"dot"`, validates leaf certificate `notBefore`/`notAfter` on startup and hot-reload (rejecting expired certificates while preserving the last-known-good acceptor), enforces listener (256), process, and per-source connection limits plus handshake/idle/read/write/query timeouts, and exports `rdns_dot_tls_handshakes_total{result}` and `rdns_dot_cert_not_after_timestamp_seconds`.
- **DoH (RFC 8484)**: listener `implemented` (HTTP/2 `h2` + HTTP/1.1 auto-negotiation over TLS with multi-cert TLS SNI `sni_certs`, `GET`/`POST` `application/dns-message` on configurable `/dns-query`, `Cache-Control: max-age=<min_ttl>` (`private` with a DNS cookie), atomic hot certificate reload, shared stream/per-source caps) and upstream forwarding `implemented` (`[[resolver.doh_forwarders]]`, HTTP/2 + HTTP/1.1 POST `application/dns-message`, Message ID `0`, TTLs reduced by the HTTP `Age`, pinned `resolve()` IP:port, `redirect::Policy::none()`, `no_proxy()`, 65535-byte cap, strict PKIX CA + SNI/SAN verification, hedged failover).
- **DoQ (RFC 9250)**: listener `implemented` (QUICv1 / TLS 1.3 with ALPN `"doq"`, 0-RTT disabled, multi-cert TLS SNI `sni_certs`, one bidirectional stream per DNS query with 2-byte big-endian length prefix and FIN, `DOQ_PROTOCOL_ERROR` on a protocol error, datagrams padded to the path MTU, zone transfers and NOTIFY under `[authoritative.transfer]`, address validation with Retry packets while half of the connections are in use, atomic hot certificate reload, shared stream/per-source caps) and upstream forwarding `implemented` (`[[resolver.doq_forwarders]]`, TLS 1.3, ALPN `"doq"`, 0-RTT disabled, Message ID `0`, one multiplexed connection per server, replaced when it is closed, quiet for 20 seconds or dead, datagrams padded to the path MTU, strict PKIX CA + SNI/SAN verification, hedged failover).

## IDNA DNS name profile (`RR-010`, RFC 5890 / RFC 5891)

- **Input form**: accepts ASCII labels, Unicode U-labels, RFC 5891 A-labels (`xn--...`), and raw non-IDNA DNS labels (`_dmarc`, `_443._tcp`, wildcard `*`).
- **Storage and wire form**: all names are normalized under UTS #46 NonTransitional (`ß` maps to `xn--zca`, NFC/NFD inputs normalize identically) and persisted/served as canonical lowercase ASCII A-labels with a trailing dot (`xn--mnchen-3ya.example.`).
- **Non-IDNA raw labels**: pure-ASCII labels outside the `xn--` prefix may hold any octet (RFC 2181 §11): `_dmarc`, `*`, `-a`, or the `0/25` of an RFC 2317 reverse zone. In text, a dot, a backslash, a space, a control character, a non-ASCII octet and `" ; ( ) @ $` are written with an escape, `\X` or `\DDD`, and are stored and returned as `\DDD`: `first\.last` becomes `first\046last`. In a URL, percent-encode the name: `/api/v1/zones/0%2F25.2.0.192.in-addr.arpa`.
- **Invalid labels**: malformed or non-canonical Punycode A-labels, RFC 5893 BiDi violations, non-ASCII dot separators (`U+3002`, `U+FF0E`, `U+FF61`), leading/trailing hyphens in internationalized labels, empty labels, and labels exceeding 63 octets after Punycode encoding are rejected with `400` (`invalid_dns_label`, `dns_label_too_long`, `dns_label_hyphen`, `dns_name_empty_label`).
- **U-label display**: `protocol::idna_profile::display_unicode_dns_name` renders valid A-labels as NFC U-labels while preserving raw labels verbatim and round-tripping losslessly back to the exact A-label.

## Architecture guarantees and catalog propagation bound (`ARCH-001` to `ARCH-004`, `AUTH-007`)

- **In-memory query path (`ARCH-001`)**: UDP, TCP, and DoT listeners answer exclusively from bounded in-memory snapshots (`ZoneCatalog` via `ArcSwap` and `CacheStore` with configured entry/byte limits) and never issue synchronous PostgreSQL queries on the DNS request path.
- **Catalog propagation bound (`ARCH-002`, release parameter)**: committed zone/record mutations and imports propagate from PostgreSQL `COMMIT` (via `LISTEN/NOTIFY` with periodic reconciliation fallback) to live authoritative DNS wire visibility within **`<= 2,000 ms` max (`<= 1,000 ms` p95)** on local/LAN PostgreSQL deployments.
- **Transactional atomicity (`ARCH-003`)**: every mutation and multi-record import executes inside one PostgreSQL transaction pinned to the expected zone revision (`If-Match` ETag). Concurrent writers racing on the same ETag serialize cleanly (one commits, one receives `412`); failed transactions leave both PostgreSQL and the served catalog at the prior committed revision.
- **Last-known-good serving (`ARCH-004`)**: failed zone-file reloads (syntax errors, broken `$INCLUDE`), invalid PostgreSQL snapshots breaking serving invariants, and rejected imports never unload or corrupt the active catalog; the previous valid zone snapshot continues answering until repaired.
- **Dynamic updates (`AUTH-007`)**: off by default, when RFC 2136 UPDATE messages receive `NOTIMP` over UDP, TCP and DoT and change nothing. With `[authoritative.transfer]` enabled, a zone accepts updates only from its `allow_update` networks, and with an allowed TSIG key when `require_tsig` or `allowed_tsig_keys` is set; any other update is refused. Updates are carried over UDP, TCP and DoT; over DoH and DoQ an UPDATE always receives `NOTIMP` and changes nothing. `allow_update` requires `source = "database"`. Updates for a secondary zone are refused unless the client is in `allow_update_forwarding` of the zone; the primary then decides about them, and this server logs them but has no audit event. An accepted update takes the same zone lock as an API write, advances the zone revision, and is recorded in the audit log with `actor_role` `ddns`, `actor` `tsig:<key name>` (or `ip:<client address>` without TSIG) and action `zone.dynamic_update`. Its records appear in the record listing like any other.

## Resolver DNSSEC validation and QNAME minimization capabilities (`REC-005`, `REC-006`)

- **DNSSEC validation (`REC-005`)**: `GET /api/v1/capabilities` reports `features.dnssec` as `enabled` when resolver and DNSSEC validation are active, and `disabled` otherwise. Automated trust-anchor rollover for the root and for configured zones (RFC 5011, durable atomic state with fsync/locking), NSEC/NSEC3/Opt-Out authenticated denial proofs, adversarial Bogus/Indeterminate fail-closed rejection (with `CD=1` bypass discipline), and pinned BIND 9 + Unbound + Knot conformance tests run continuously in CI.
- **QNAME minimization (`REC-006`, RFC 9156 / RFC 8020)**: `GET /api/v1/capabilities` reports both `features.qname_minimization` (`enabled` or `disabled`) and a structured `qname_minimization` object (`configured`, `effective`, `reason`). In forwarding mode (`resolution_mode = "forwarder"`), the server emits a startup warning if `qname_minimization = true` is configured, sends the original client question to configured forwarders, and reports `effective: false` with `reason: "forwarding_mode_sends_original_question"` and `features.qname_minimization: "disabled"`.
- **Zone transfers and authoritative DNSSEC scope (`AUTH-006`, `AUTH-008`)**: `GET /api/v1/capabilities` reports `features.zone_transfers = "enabled"` when authoritative mode is active and `[authoritative.transfer].enabled = true` (supporting opt-in RFC 5936 AXFR, RFC 1995 IXFR, RFC 1996 NOTIFY, and RFC 8945 TSIG across TCP/DoT/DoQ and UDP), and `"disabled"` by default (fail-closed `NOTIMP`). `authoritative_dnssec` reports `record_storage_and_serving = "enabled"` in authoritative/both mode, and `online_zone_signing = "enabled"` plus `key_rollover = "enabled"` (with `authenticated_responses_require_pre_signed_records = false`) when `[authoritative.dnssec].enabled = true` (`"disabled"` and `true` otherwise).



