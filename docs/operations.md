---
description: "Operating Secure DNS Manager: management tasks per interface, metrics, logging, database roles and migrations, and a hardening checklist."
---

# Management operations and surface parity

This matrix describes the implemented management contract. It separates operations that share the REST backend from client-only conveniences and target features that do not yet exist. A row marked implemented does not imply that every client has been tested together against a disposable live database.

## Capability matrix

| Capability | REST API | Web UI | `rdns-admin` | MCP | Current boundary |
|---|---|---|---|---|---|
| Capabilities | `GET /api/v1/capabilities` | Status/capabilities summary | `capabilities` | `dns_capabilities` | Reports server/API schema versions, mode, and per-transport listener/upstream status without secrets |
| Health check | `GET /api/v1/health` (Bearer token required) | Status page and sidebar indicator | `health` (Bearer token required) | `dns_api_health` (Bearer token required) | Authenticated process, database, per-listener readiness, zone-sync state, and configured warnings |
| List zones | `GET /api/v1/zones` | Name search, status filter, sortable name and status columns | `zones list` (`--sort`) | `dns_list_zones` (`sort`) | Includes active and inactive zones, `load_state` sync metadata, and cursor pages bound to sort and filters |
| Read one zone/SOA | `GET /api/v1/zones/{zone}` | Zone detail | `zones get` | `dns_get_zone` | Includes revision, `load_state`, and strong ETag |
| Create zone | `POST /api/v1/zones` | Form; creates inactive draft | `zones create`; creates inactive draft | `dns_create_zone`; creates inactive draft | Admin role required; activation requires an active apex NS |
| Update SOA or zone active state | `PATCH /api/v1/zones/{zone}` | Form and activate/deactivate actions | `zones update` | `dns_update_zone` | Admin role and current ETag required |
| Delete zone | `DELETE /api/v1/zones/{zone}` | Exact zone named in confirmation | `zones delete`; explicit confirmation | `dns_delete_zone`; exact-name confirmation | Admin role and current ETag required; cascades to records |
| List zone records | `GET /api/v1/zones/{zone}/records` | Search, type/class/status filters, sortable name, type, TTL and status columns | `records list` (`--sort`) | `dns_list_records` (`sort`) | Cursor pages bound to sort, filters and zone revision ([Pagination](api.md#pagination)); response carries parent-zone ETag |
| Read one record by ID | `GET /api/v1/zones/{zone}/records/{record_id}` | Record detail/edit load | `records get` | `dns_get_record` | Returns one record and current parent-zone ETag under a zone share lock |
| Create record | `POST /api/v1/zones/{zone}/records` | Type-aware form, active-state checkbox, validation feedback | `records create --active true\|false` (defaults true) | `dns_create_record` with optional `active` (defaults true) | Admin role and current ETag required; managed zones are IN-only |
| Update record | `PUT /api/v1/zones/{zone}/records/{record_id}` | Edit form | `records update` | `dns_update_record` | Admin role and current ETag required |
| Delete record | `DELETE /api/v1/zones/{zone}/records/{record_id}` | Exact record named in confirmation | `records delete`; explicit confirmation | `dns_delete_record`; ID confirmation | Admin role and current ETag required |
| Zone export (JSON v1) | `GET /api/v1/zones/{zone}/export` | Download canonical JSON v1 export | `zones export` | `dns_export_zone` | Snapshot read under `REPEATABLE READ, READ ONLY`; 1 MiB response cap |
| Zone import preview/apply (JSON v1) | `POST /api/v1/imports/validate`, `POST /api/v1/imports` | Import review/apply flow | `zones import validate`, `zones import apply --preview-id` | `dns_validate_import`, `dns_start_import` | Preview is read-only (`readonly` or `admin`); apply requires `admin`, `X-Import-Plan`, and `If-Match`/`If-None-Match` (max 1 MiB, 10,000 records) |
| BIND zone file conversion | `POST /api/v1/imports/convert` | Import page, by choosing a zone file | `zones import convert` | `dns_convert_zone_file` | Read-only (`readonly` or `admin`); returns the JSON v1 document for import preview/apply ([grammar](api.md#bind-zone-file-import)) |
| Runtime statistics | `GET /api/v1/runtime/stats` | Status/runtime telemetry view | `stats --runtime` | `dns_runtime_stats` | Versioned snapshot with `boot_id`, `started_at_unix_ms`, cache and UDP counters. Server-wide and per-zone inventory and query counters: `GET /api/v1/stats` and `GET /api/v1/zones/{zone}/stats` (`rdns-admin stats`, `stats --zone`) |
| Audit events | `GET /api/v1/audit` | Audit log page with zone/actor/action filters and cursor paging | `audit list` (`--zone`, `--actor`, `--action`, `--limit`, `--cursor`, `--all`) | `dns_list_audit_events` | Append-only PostgreSQL `audit_events` written transactionally on mutations; read-only across all four surfaces |
| Caller and sign-in sessions | `GET` and `DELETE /api/v1/auth/session`, `GET /api/v1/auth/sessions`, `DELETE /api/v1/auth/sessions/{session_id}` | Name in the sidebar, sign out, open sessions in Settings | `auth whoami`, `auth sessions`, `auth revoke` | `dns_whoami`, `dns_list_sessions`, `dns_revoke_session` | Ending another person's session needs the admin role on the server ([rules](api.md#sign-in-with-an-identity-provider-sec-015)) |
| Sign-in with an identity provider | `GET /api/v1/auth/methods`, `POST /api/v1/auth/oidc/start`, `POST /api/v1/auth/oidc/complete` | Sign-in page and expired-session notice | Not applicable | Not applicable | Needs a browser and a person; the CLI and MCP use configured tokens |
| Theme and language | Not applicable | System/light/dark and Italian/English | Not applicable | Not applicable | Browser-local preferences, not server settings |
| Read-only demo | Not applicable | Yes | Not applicable | Not applicable | Synthetic data; no network writes; not live-operation evidence |
| Cache flush | `POST /api/v1/cache/flush` | Analytics page | `cache flush` | `dns_flush_cache` | Admin only and audited; flushes the whole recursive cache or one name |
| Asynchronous imports | `POST /api/v1/imports?async=true`, `GET /api/v1/jobs`, `GET` and `DELETE /api/v1/jobs/{job_id}` | Import page | `jobs list`, `jobs get`, `jobs cancel` | `dns_list_jobs`, `dns_get_job`, `dns_cancel_job` | Cancellation does not undo a job that has already committed |
| Runtime settings | `GET` and `PATCH /api/v1/settings` | Settings page | `settings get`, `settings set` | `dns_get_settings`, `dns_update_settings` | Admin only for changes; secrets are reported as set or unset, never returned |
| Forward zones | `GET /api/v1/forward-zones`, `PUT` and `DELETE /api/v1/forward-zones/{zone}` | Forward zones page | `forward-zones list`, `set`, `delete` | `dns_list_forward_zones`, `dns_set_forward_zone`, `dns_delete_forward_zone` | Admin role and the collection ETag required for changes; in force without a restart, with a cache flush ([rules](api.md#forward-zones-mgmt-018)) |

## Shared write rules

- The REST API owns persistence and validation. The UI, CLI, and MCP adapters do not connect directly to PostgreSQL.
- Every route except the three sign-in routes requires Bearer authentication; every route returns an `X-Request-Id` correlation header. Tokens carry a role (`admin` or `readonly`): `readonly` tokens can call `GET`/`HEAD` routes, `POST /api/v1/imports/convert` and `POST /api/v1/imports/validate`, while all mutating routes require `admin` (otherwise HTTP 403).
- Every committed mutation inserts an append-only row into PostgreSQL `audit_events` (`outcome = "committed"`) inside the same transaction; rolled-back writes leave no orphan audit entries. Forbidden RBAC attempts by authenticated `readonly` principals are persisted with `outcome = "denied"` (`action = "auth.denied"`), and unauthenticated 401 rejections emit structured `rdns::audit` logs. Bearer tokens, passwords, and raw RDATA fields are redacted by default before storage or logging (`SEC-007`).

## Observability, metrics, and query logging policy

### Prometheus metrics (`OPS-001`, `OPS-002`)

When `[metrics].enabled = true`, the server serves Prometheus text format (`0.0.4`) on `GET` and `HEAD /metrics` (rejecting other methods with HTTP 405 `Allow: GET, HEAD`). Non-loopback bindings require explicit `[metrics].allow_unauthenticated_network = true`.

| Metric family | Type | Unit | Bounded labels |
|---|---|---|---|
| `rdns_queries_total` | counter | queries | `transport` (`udp`,`tcp`,`dot`,`doh`,`doq`), `rcode` (`NOERROR`,`FORMERR`,`SERVFAIL`,`NXDOMAIN`,`NOTIMP`,`REFUSED`,`BADVERS`,`OTHER`) |
| `rdns_query_path_total` | counter | queries | `path` (`authoritative`,`cache_hit`,`recursive`,`rpz`,`refused_acl`,`rate_limited`,`rrl_slipped`,`rrl_dropped`,`malformed`) |
| `rdns_query_duration_seconds` | histogram | seconds | `transport`, `le` (10 fixed buckets + `+Inf`) |
| `rdns_cache_{entries,max_entries,estimated_bytes,max_estimated_bytes}` | gauge | entries / bytes | none |
| `rdns_cache_{hits,misses,insertions,admission_rejections,evictions}_total` | counter | events | none |
| `rdns_udp_{inflight_rejections,resolution_timeouts}_total` | counter | queries | none |
| `rdns_dnssec_validations_total` | counter | validations | `outcome` (`secure`,`insecure`,`bogus`,`indeterminate`) |
| `rdns_upstream_errors_total` | counter | errors | `kind` (`timeout`,`io_error`,`servfail`) |
| `rdns_stream_connections_active` / `rdns_stream_rejections_total` | gauge / counter | connections | `transport` (`tcp`,`dot`,`doh`,`doq`), `scope` (`listener`,`process`,`per_source`) |
| `rdns_dot_tls_handshakes_total` | counter | handshakes | `result` |
| `rdns_dot_cert_not_after_timestamp_seconds` | gauge | unix seconds | none (earliest DoT leaf expiry across default and `sni_certs`) |
| `rdns_rpz_action_hits_total` | counter | hits | `action` |
| `rdns_notify_dropped_total` | counter | notifications | none |
| `rdns_info` | gauge | constant `1` | `version` |
| `rdns_reloads_total` / `rdns_last_reload_timestamp_seconds` | counter / gauge | reloads / unix seconds | `component` (`rpz`,`tls`,`zones`), `result` (`ok`,`error`) |
| `rdns_rpz_zone_rules` / `rdns_rpz_zone_hits_total` | gauge / counter | rules / hits | `zone` (configured RPZ zone names only) |
| `rdns_dns_cookie_requests_total` | counter | queries | `result` (`malformed`,`client_only`,`invalid`,`valid`); queries with a DNS cookie, without dynamic updates and TCP zone transfers |
| `rdns_dns_badcookie_responses_total` | counter | responses | none |
| `rdns_process_start_time_seconds` | gauge | unix seconds | none |

Metrics never attach client IPs, arbitrary QNAMEs, RDATA, bearer tokens, or other user-controlled values as labels.

### Query-level logging policy (`OPS-002`)

- **Opt-in by default**: `[logging].query_log = false`.
- **Redacted by default**: `[logging].query_log_redact = true` masks IPv4 sources to `/24`, IPv6 sources to `/48`, omits ephemeral source ports, and strips subdomain labels to the final two-label suffix (`*.example.com.`, or `<redacted>` for root/single-label queries).
- **Access control**: setting `[logging].query_log_file` opens a dedicated JSONL query log with owner-only `0600` permissions on Unix, isolating query logs from general stdout/stderr operational logs. When writing to stdout/journald, operators must restrict journal/unit read access to the `rdns` service group.
- **Retention policy**: `[logging].query_log_retention_days` (default `7`, valid `1..=365`) declares the maximum retention window enforced by host `logrotate` (`rotate <N>`, `daily`, `compress`, `create 0600 rdns rdns`) or `systemd-journald` (`MaxRetentionSec=<N>day`).

### Dashboard statistics reconciliation and restart semantics (`OPS-004`)

`GET /api/v1/runtime/stats` reads the same atomic `CacheStore` and `MetricsRegistry` instances that feed Prometheus `/metrics`. Every response includes `boot_id` (unique per process start), `started_at_unix_ms` (matching `rdns_process_start_time_seconds`), and `sampled_at_unix_ms`. Counters are cumulative from process start and reset to zero on restart; the Analytics UI displays `boot_id` and `started_at_unix_ms` and shows an explicit counter-reset notice whenever `boot_id` changes across polls.
- A new zone is an inactive draft. It needs at least one active apex IN NS record before activation.
- Every mutation of an existing zone, including record mutations, requires that zone's current strong ETag. Missing preconditions return HTTP 428; stale preconditions return HTTP 412 without applying the write.
- Record types exposed by the UI and management API are enumerated in [`ui/src/lib/recordTypes.ts`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/ui/src/lib/recordTypes.ts). Some types have structured presentation editors; others use RFC 3597 `\\# length hex` RDATA while preserving the registered type code. Numeric `TYPE####` input is accepted as RFC 3597 data for codes 1-127 and 256-65534; query/meta types (128-255), OPT/41, 0 and 65535 are rejected. This list is a supported subset of the IANA registry. DNSSEC record-management support does not imply that every DNSSEC operation or validation path is complete.
- Searching, filtering and sorting happen on the server for every surface. The UI sends the API's own `q`, `type`, `class`, `active` and `sort` parameters, shows the rows in the order the API returns them, and reads further pages with the API cursor; it does not filter or sort locally.

## Verification evidence and limits

The following suites cover parts of this matrix:

| Evidence | Command or artifact | What it covers | What it does not prove |
|---|---|---|---|
| Rust tests | `cargo test --all-features` | API validation, zone invariants, CLI argument/request construction, DNS wire and resolver unit cases | Browser usability or a PostgreSQL notification-loss recovery bound |
| UI tests | `cd ui && npm test` | API client ETag behavior, demo behavior, record-type contract, locale/theme settings | Authenticated UI CRUD against a live database |
| Cross-surface integration | `tests/parity/run.sh` | REST, `rdns-admin`, MCP stdio, authenticated browser UI, selected authoritative UDP answers, PostgreSQL missed-notification recovery, listener backend reconnection, and last-known-good preservation after malformed zone load; local propagation observations have a nine-second test bound | Exhaustive coverage of every record type/RFC case, concurrency, production propagation SLA, or TCP/TLS behavior |
| MCP tests | `python3 -m unittest discover -s mcp -p 'test*.py' -v` | MCP protocol, HTTP adapter, and safety behavior | Live behavior unless the explicitly gated live suite is configured |
| API/wire integration | `python3 tests/conformance/dns_api_and_wire.py`; `tests/conformance/negative_soa_ttl_wire.py` (included in `tests/parity/run.sh`) | Authenticated REST CRUD and selected UDP/TCP DNS answers; dedicated AUTH-002 gate checks authoritative negative SOA TTLs for mismatched SOA TTL/MINIMUM | Complete UI/CLI/MCP parity or all DNS RFC cases |

The parity runner prints per-surface evidence for the tested fixture and removes its temporary Compose resources on exit. The exact runtime environment, tested revision, and output must accompany release acceptance; this sampled matrix does not replace the broader release gates in [`SPECS.md`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/SPECS.md).

The propagation bound is in the [API reference](api): within 2 seconds on a local or LAN database. An invalid database snapshot leaves the previous valid answer served.

## Database roles and migrations

The database uses three PostgreSQL roles. The serving process never applies migrations and never holds DDL rights.

| Role | Secret | Used by | Rights |
| --- | --- | --- | --- |
| Bootstrap superuser (`POSTGRES_USER`, `rdns` in Compose) | `POSTGRES_PASSWORD` | `deploy/db-init.sql` only | Superuser; no runtime service holds it |
| `rdns_migrate` | `RDNS_MIGRATE_PASSWORD` (`RDNS_MIGRATE_DATABASE_URL`) | `rdns --migrate-only` | Owns every object in schema `public`; `USAGE, CREATE` on schema `public`; `CONNECT` on the database |
| `rdns_app` | `RDNS_APP_PASSWORD` (`RDNS_DATABASE_URL`) | the `rdns` server | `SELECT, INSERT, UPDATE, DELETE` on data tables; `SELECT, INSERT` on `audit_events`; `SELECT` on `_sqlx_migrations`; `USAGE, SELECT, UPDATE` on sequences; no `CREATE`, no temporary tables, no role memberships |

Both roles are `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS`. `PUBLIC` holds no right on the database and no `CREATE` on schema `public`.

The audit trail is append-only at two levels: `rdns_app` has no `UPDATE`, `DELETE` or `TRUNCATE` right on `audit_events` and, not being the owner, cannot disable its triggers; the triggers reject `UPDATE`, `DELETE` and `TRUNCATE` even for the owner. A superuser can still change any table: keep the bootstrap credential out of every runtime service.

**Order on every deployment and upgrade:**

1. Run `deploy/db-init.sql` with `psql` as the bootstrap superuser. It is idempotent: it creates missing roles, resets their attributes and passwords, removes any role membership they hold, moves ownership of existing objects to `rdns_migrate`, and sets the rights above, so a database created by the old single-role layout is upgraded in place and rights added by hand are taken back. The passwords are read from the environment with `\getenv`, never from the command line:

   ```sh
   RDNS_APP_PASSWORD=... RDNS_MIGRATE_PASSWORD=... \
     psql -h <host> -U <superuser> -d rdns -v ON_ERROR_STOP=1 -f deploy/db-init.sql
   ```

   Set the variables from your secret manager or a root-owned file with mode 0600 rather than typing them in a shell.
2. Run `RDNS_MIGRATE_DATABASE_URL=postgres://rdns_migrate:...@<host>:5432/rdns rdns --migrate-only`. It reads only `RDNS_MIGRATE_DATABASE_URL` (not the TOML file), applies pending migrations, prints `Database migrations applied successfully` and exits 0; on any error it exits non-zero with database URLs redacted. A second run is a no-op.
3. Start `rdns` with `RDNS_DATABASE_URL` for `rdns_app`. Before any listener binds, it compares the embedded migrations with `_sqlx_migrations` and exits non-zero, naming `rdns --migrate-only` and `RDNS_MIGRATE_DATABASE_URL`, when a migration is pending, failed or has another checksum. It also refuses a schema newer than the binary (an applied version it does not embed), for example after a binary rollback.

Docker Compose runs these steps as the one-shot services `db-init` and `rdns-migrate`; `rdns` starts only after both completed successfully. The Helm chart runs step 2 as a `pre-install,pre-upgrade` hook Job from `migrations.existingSecret`; step 1 needs superuser access to the external database and stays an operator task. For systemd and FreeBSD rc.d, run steps 1 and 2 before `systemctl start rdns` or `service rdns start`, and again before starting an upgraded binary.

### Rolling back an upgrade

Migrations have no down scripts, and a server refuses a schema newer than its binary (step 3). Going back to an earlier release therefore means going back to the database as it was before the upgrade:

1. Before every upgrade, back up the database with `deploy/scripts/backup-postgres.sh`, and the DNSSEC files if signing or RFC 5011 tracking is on ([Backup and restore](/backup-restore)). Record the image digest or release archive that is running.
2. To roll back, stop `rdns`, restore that backup into an empty database with `deploy/scripts/restore-postgres.sh`, run `deploy/db-init.sql` on it, and start the recorded image or binary against it. Never run the newer release's `rdns --migrate-only` on the restored database.
3. Changes committed after the backup are not in it: make them again after the rollback.

### Starting while PostgreSQL is unreachable

By default a server that cannot reach PostgreSQL at startup exits non-zero. With a snapshot file it starts from the last catalog PostgreSQL confirmed instead:

```toml
[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
snapshot_file = "/var/lib/rdns/catalog.snapshot.json"
snapshot_max_age_secs = 604800   # 60..=31536000, default 7 days
```

- **What the file holds.** The stored rows of every zone the server serves from PostgreSQL, at the revision it loaded, and the stored forward zones. No credential, token or DNSSEC key. Format `secure-dns-manager.catalog-snapshot` v1: JSON with a SHA-256 checksum of its contents.
- **When it is written.** Within 30 seconds of a change to the served catalog or the forward zones, and at least once an hour while PostgreSQL keeps confirming the catalog. Each write creates a new file with mode 0600 in the same directory, syncs it, renames it over the old one and syncs the directory, so a crash leaves the old file or the new one. The directory must be writable by the service user; with `[security] sandbox = true` it is added to the writable paths.
- **When it is used.** Only when the connection at startup fails because PostgreSQL cannot be reached: the connection is refused, closed or times out, or PostgreSQL answers with SQLSTATE class 08 or 57P01 to 57P03. A rejected login, a TLS failure, a missing database, a pending or failed migration, or a schema newer than the binary stop the start as without a snapshot. So does a file that fails its checksum, has another format, or was last confirmed more than `snapshot_max_age_secs` ago.
- **While serving it.** Zones are loaded with the same checks as from PostgreSQL, and signed again with the keys in `key_directory` when online signing is on. The forward zones of the file are in force before any listener answers. `GET /api/v1/health` answers 503 with `"database": "unavailable"`, `zone_sync.catalog_source = "snapshot"` and `zone_sync.snapshot_confirmed_at_unix_ms`. Every other API request gets 503 `database_unavailable` after authentication, and RFC 2136 updates get SERVFAIL. The stored runtime settings are applied once PostgreSQL is back.
- **Recovery.** The server retries PostgreSQL after 1, 2, 4 and more seconds, at most 30 seconds apart. Once it connects, it verifies the migrations, applies the stored forward zones and reconciles the catalog, then follows PostgreSQL as after a normal start and accepts writes again. If the schema check fails, it keeps serving the file, refuses writes and logs the reason at error level on every retry.
- The file is one server's copy of what it serves. Keep it on local storage, one per server. It is not a backup: see [Backup and restore](/backup-restore).

## Sign-in with an identity provider

Register a client at the provider, of type *web* or *confidential*, with the authorization code flow and this redirect URI: the public address of the web UI followed by `/login/callback`. Then add to `rdns.toml`:

```toml
[api.oidc]
issuer = "https://id.example.com/realms/ops"
client_id = "secure-dns-manager"
client_secret_env = "RDNS_OIDC_CLIENT_SECRET"
redirect_uri = "https://dns.example.com/login/callback"
display_name = "Example ID"          # the name on the button

# Everyone in this group administers the whole server.
[[api.oidc.roles]]
group = "dns-admins"
role = "admin"

# This group changes one zone and sees no other.
[[api.oidc.roles]]
group = "web-team"
role = "admin"
zones = ["shop.example.com"]
```

Put the secret in the environment of `rdns`, not in the file, and restart. A person in none of the groups cannot sign in.

| Setting | Default | Meaning |
|---|---|---|
| `issuer` | required | The issuer exactly as the provider's `/.well-known/openid-configuration` states it, including a final `/` if there is one |
| `client_secret_env` | none | Without it, the server is a public client protected by PKCE alone |
| `scopes` | `["profile", "email"]` | Requested in addition to `openid`; some providers need `groups` here |
| `groups_claim` | `groups` | The claim with the user's groups, in the ID token or in the userinfo answer |
| `username_claim` | `preferred_username` | The name in the audit log. It is a label: a session belongs to the provider's user ID |
| `session_minutes` | `480` | 5 to 1440. It also bounds how long a removed group keeps its role |
| `ca_file` | system CAs | PEM bundle for a provider behind a private CA |

Notes:

- **The UI needs HTTPS** (or `localhost`): browsers offer the SHA-256 that PKCE needs only there. The issuer must be `https` too, except on loopback.
- **Name resolution.** `rdns` finds the provider through the resolver of the operating system. If that is `rdns` itself, keep the provider's name in a zone or forwarder that works without a sign-in.
- **Keycloak** sends no groups by default: add a *Group Membership* mapper with the claim name `groups` and *Full group path* off, or write the groups with their leading `/`.
- **Authelia** needs `scopes = ["profile", "email", "groups"]`.
- **Microsoft Entra ID** sends group object IDs, so use those as `group`. For a user in more than 200 groups it leaves the claim out, and the sign-in is refused: limit the claim to the groups assigned to the application, or use application roles with `groups_claim = "roles"`.
- **Keep one configured admin token.** It works when the provider does not.
- To remove someone at once, disable the account at the provider, then end the open sessions (`rdns-admin auth sessions`, `rdns-admin auth revoke <id>`). Signing out here does not end the session at the provider.

## Changing the DNS cookie secret

Without `[edns].cookie_secret` the server makes its own secret and replaces it within a day, so there is nothing to do.

Servers that answer on the same address, such as an anycast group, need the same configured secret, which is never replaced automatically. RFC 7873 asks to change it at least every 36 days. Do it in three steps, so that every server accepts the cookies of the others throughout (RFC 9018 §5). `[edns]` is read only at startup: restart each server in every step.

1. On every server, keep `cookie_secret` and set `cookie_previous_secret` to the **new** secret (`openssl rand -hex 16`).
2. When all servers have it, swap the two values on every server.
3. At least one hour after the last restart of step 2, remove `cookie_previous_secret` everywhere.

## Changing DNSSEC keys

For a zone that `rdns` signs, a new key or algorithm comes in several steps (RFC 6781 §4.1), because resolvers keep the earlier records for their TTL. Each step is an action in the zone's DNSSEC panel in the UI, in the API, the CLI or MCP:

```bash
rdns-admin zones dnssec example.com
rdns-admin zones dnssec-action example.com --action start_ksk_rollover
```

The first command, and the answer to every action, has `next_steps`: which action comes next, and from when (`not_before_unix`). An action that comes too early is refused with 409 `dnssec_step_too_early`.

| Change | Actions, in order |
|---|---|
| Zone-signing key (ZSK) | `prepublish_zsk`, `activate_zsk`, `purge_retired` |
| Key-signing key (KSK) | `start_ksk_rollover`, new DS record in the parent zone, `ds_published`, `finish_ksk_rollover --keep-key-tag <new>` |
| Algorithm | `start_algorithm_rollover --algorithm <new>`, `advance_algorithm_rollover`, new DS record in the parent zone, `ds_published`, `advance_algorithm_rollover`, `advance_algorithm_rollover` |

**The DS record.** The server says for each DS record what the parent zone should do with it: `publish`, `wait` or `remove`. Replace the DS records at the registrar only when the new one says `publish`. A parent that reads CDS or CDNSKEY does it by itself: these records change when the wait is over, within an hour (`resign` does it at once). The server does not look at the parent zone. Run `ds_published` only when every server of the parent zone has the new DS record and no longer the old one:

```bash
for ns in $(dig +short NS com); do dig +short @"$ns" DS example.com; done
```

**The waits** follow the TTLs of the zone and three settings of `[authoritative.dnssec]`. Set them before the first rollover:

- `propagation_delay_secs` (3600): the time until every secondary server has a new version of the zone. If NOTIFY does not reach a secondary, that is up to the refresh time of the SOA record.
- `parent_ds_ttl` (86400): the TTL of the DS records in the parent zone.
- `parent_propagation_delay_secs` (3600): the same as the first one, for the parent zone.

**Algorithm.** During the change the zone has two signatures for each record set, so answers and zone transfers are larger. `cancel_algorithm_rollover` goes back until the new DS record may be in the parent zone. Also set `algorithm` in the configuration file, for zones that get their first keys later. A release before this one cannot read the key file of a zone in the middle of an algorithm change.

**Compromised key.** `--force` skips the waits and the confirmation of the DS record. Resolvers that validate can then fail for the zone until their caches expire. For a compromised KSK, do not remove the old key before the parent has the DS record of the new one: the attacker's version of the zone would validate, and yours would not (RFC 6781 §4.2.1). For a zone without a DS record in the parent, `--force` in place of `ds_published` is harmless.

**Trust anchors.** Resolvers that have the KSK of the zone as a configured trust anchor need the new key before `finish_ksk_rollover`, or the last two steps of an algorithm change. `rdns` does not set the REVOKE flag (RFC 5011) on the old key.

Keep the TTLs of the zone below `resign_before_expiry_secs` (3 days): a signature that expires in a cache takes its record with it. The server logs a warning otherwise.

## Turning DNSSEC off for a zone

A zone that stops being signed while the parent still has its DS records fails validation everywhere, so the DS records go first. If the parent or the registrar reads CDS or CDNSKEY (RFC 7344, RFC 8078), the zone can ask for it:

1. Add the record `CDS 0 0 0 0` at the zone apex, in the UI, through the API, in the zone file or with a dynamic update. `CDNSKEY 0 3 0 0` does the same. The online signer then publishes both signals, signed by the KSK, in place of the records of its own keys, also with `publish_cds = false`.
2. Wait until the parent no longer publishes DS records, then for the TTL that they had. The zone stays signed all this time. If the parent does not read these records, remove the DS records at the registrar.
3. Take the zone out of `[authoritative.dnssec]` `zones`, or turn signing off, and restart. Delete the records added in step 1.

To cancel before step 3, delete those records: the server publishes the CDS and CDNSKEY of its keys again.

The signal must be the only record of its type at the apex. A zone file that also has the CDS of a key does not remove anything: the server logs a warning and keeps publishing the records of its keys. It also warns about CDS and CDNSKEY records that a parent would ignore or refuse.

## Production deployment and hardening checklist

- **Kubernetes / Helm (`deploy/helm/rdns/`)**:
  - Supply `RDNS_DATABASE_URL` (role `rdns_app`) and `RDNS_API_TOKEN` (>= 32 random bytes) through an external Secret (`existingSecret`), never in `values.yaml`.
  - Supply `RDNS_MIGRATE_DATABASE_URL` (role `rdns_migrate`) through a second Secret (`migrations.existingSecret`); only the migration hook Job mounts it. Prepare the roles with `deploy/db-init.sql` first (see [Database roles and migrations](#database-roles-and-migrations)).
  - Keep default pod/container security settings: `runAsNonRoot: true`, `readOnlyRootFilesystem: true`, `allowPrivilegeEscalation: false`, `capabilities.drop: [ALL]`, `seccompProfile: RuntimeDefault`, and `automountServiceAccountToken: false`.
  - Pin `image.digest` (`sha256:...`) from the GHCR release image and verify its SLSA provenance attestation (`gh attestation verify`).
  - Keep `podDisruptionBudget.enabled: true` and `networkPolicy.enabled: true` with explicit pod/namespace selectors for API (8080) and metrics (9153); terminate TLS in front of the Management API.
  - The chart's `config` sets `[api] allow_plain_http_network = true` and `[metrics] allow_unauthenticated_network = true`: the Management API serves plain HTTP on the pod network, so its bearer token crosses that network in clear text, and metrics need no credential. With the default `networkPolicy`, no pod is admitted to ports 8080 and 9153, provided the cluster's CNI enforces NetworkPolicy. Before setting `allowApiFromPodLabels`, put TLS on the path to the API (a TLS-terminating sidecar or service-mesh mTLS), or bind the API to loopback behind such a sidecar and set `allow_plain_http_network = false`.
- **Linux systemd (`dist/rdns.service`)**:
  - Run as dedicated `rdns:rdns` user with `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, and `CapabilityBoundingSet=CAP_NET_BIND_SERVICE`.
  - Keep `/etc/rdns/rdns.toml` free of inline credentials and pass secrets through an `EnvironmentFile=` line added to the unit, pointing to a root-owned file with mode `0600` (the shipped unit has none).
- **Docker Compose (`docker-compose.yml`)**:
  - Keep all images pinned by `@sha256:` digest, `cap_drop: [ALL]`, `read_only: true`, `no-new-privileges:true`, explicit `mem_limit`/`pids_limit`, and loopback-only published ports unless explicitly placed behind network ACLs and TLS.

## Runtime controls added in v2.7.1 to v2.7.3

- **Effective config inspection (`--print-config`)**: run `rdns -c /etc/rdns/rdns.toml --print-config` to emit the resolved effective configuration as JSON with database URI passwords redacted (`<redacted>`) and API token entries limited to env var names, IDs, and roles.
- **Singleton lock path (`RDNS_LOCK_PATH`)**: overrides the default singleton lockfile path; otherwise `rdns` tries `<pidfile_dir>/rdns.lock` and falls back to `/var/run/rdns.lock`.
- **Configurable listener ceilings (`[limits]`)**: `tcp_max_connections` (default `512`), `doh_max_connections` (default `256`), and `doq_max_connections` (default `256`), each validated in `1..=65535`. `tcp_max_connections` applies to each TCP listener; on top of it, all TCP and DoT listeners together accept at most 768 connections (`MAX_DNS_STREAM_CONNECTIONS`), and each DoT listener at most 256 (`MAX_DOT_CONNECTIONS`). Both are fixed at build time, so a `tcp_max_connections` above 768 admits no more connections. DoH and DoQ are outside that shared budget.
- **Optional DNSSEC key encryption at rest (`RDNS_DNSSEC_KEY_ENCRYPTION_KEY`)**: accepts a 64-hex-character (32-byte) AES-256 key to encrypt persisted authoritative DNSSEC key bundles (`rdns-encrypted-key-bundle-v1`, AES-256-GCM with per-write 12-byte CSPRNG nonce and zone-bound AAD). Legacy plaintext bundles remain readable for migration.
- **Continuous verification workflows**: `.github/workflows/coverage.yml` publishes LCOV coverage (`cargo-llvm-cov 0.9.4`) on `main`, weekly schedule, and manual dispatch; `.github/workflows/sanitizers.yml` runs targeted concurrent unit tests under nightly ThreadSanitizer weekly and on manual dispatch.

## Related contracts

- [REST API and validation](api.md)
- [OpenAPI 3.1 contract](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/openapi/api-v1.openapi.json)
- [MCP adapter setup](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/mcp/README.md)
- [System requirements and release gates](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/SPECS.md)
- [RFC conformance](RFC_COMPLIANCE.md)
