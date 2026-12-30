---
description: "What the DNS server, the management API and the hardening cover, and the limits of each."
---

# Features and limits

This page lists what the server does and where each feature stops. `GET /api/v1/capabilities` reports which features a running server has enabled.

## Recursive resolver

Iterative resolution from root hints (with authenticated, TTL-bounded, bogon-filtered RFC 8109 startup root priming and automatic fallback), CNAME chain following, and configurable recursion depth. Iterative upstream queries use bounded cold-cache QNAME minimization (RFC 9156); forwarding mode passes the original question to configured forwarders. With DNSSEC validation on, a missing name in a zone that uses compact denial (RFC 9824) is reported as NXDOMAIN to clients that do not ask for DNSSEC data. Active resolution mode (`iterative` vs `forwarder`) is reported by `GET /api/v1/capabilities`.

```toml
[resolver]
forwarders = []
# DNSSEC validation is enabled by default.
dnssec = true
# RFC 9156 minimization applies to iterative resolution.
qname_minimization = true
max_recursion_depth = 30
```

`[[resolver.forward_zones]]` sends a domain to its own servers. An unsigned private zone, such as Active Directory, needs `dnssec = false` on its entry; see [Configuration examples](/use-cases#forward-a-private-zone-to-its-own-servers). With PostgreSQL and the management API, forward zones can also be changed [without a restart](/api#forward-zones-mgmt-018).

### Defenses against forged answers

Every plain DNS query to another server leaves from a random UDP port between 1024 and 65535 with a random ID, and carries a DNS cookie where the server supports them (RFC 5452, RFC 7873). Equal queries that arrive together are sent once. When a query gets ten wrong responses, somebody is probably guessing: the server logs a warning and asks over TCP.

Two settings are for hosts with other services or several addresses:

```toml
[resolver]
# UDP ports that queries must not take, because another service on this host
# may need them, for example RADIUS or a VPN.
outgoing_avoid_ports = ["1812-1813", "51820"]
# Addresses of this host that queries leave from. Several addresses make a
# forged answer harder still. Default: the operating system chooses.
outgoing_addresses = ["192.0.2.53", "192.0.2.54", "2001:db8::53"]
```

Ports in the Linux setting `net.ipv4.ip_local_reserved_ports` are avoided too. A firewall must let the queries out from any source port, and a NAT device in front of the server must not renumber the ports in order.

## Authoritative server

Serve zones from RFC 1035 zone files or from a PostgreSQL backend. PostgreSQL `LISTEN/NOTIFY` drives hot zone reloads without restart, backed by periodic revision reconciliation as a recovery path.

With `snapshot_file` set, a server that cannot reach PostgreSQL at startup serves the last catalog PostgreSQL confirmed, read-only, until PostgreSQL is back ([Operations](/operations#starting-while-postgresql-is-unreachable)).

- **Zone transfers and NOTIFY:** off by default; AXFR, IXFR and NOTIFY then receive `NOTIMP`. With `[authoritative.transfer]` `enabled = true`, the server serves AXFR (RFC 5936) over TCP, DoT and DoQ, and IXFR (RFC 1995) from a bounded in-memory journal with AXFR fallback, to the networks in `allow_transfer`. It sends NOTIFY (RFC 1996) to `also_notify` and accepts it from `allow_notify`. A secondary that does not reply to a NOTIFY is notified again up to five times over about five minutes. TSIG (RFC 8945) supports HMAC-SHA256, HMAC-SHA384 and HMAC-SHA512, and HMAC-SHA1 for old peers with `allow_hmac_sha1 = true`; `require_tsig` makes it mandatory.
- **Secondary zones:** `[[authoritative.secondary_zones]]` pulls a zone from its primaries with SOA refresh and AXFR or IXFR, optionally with a TSIG key. With `allow_update_forwarding`, it passes dynamic updates for the zone on to the primaries.
- **Dynamic updates (RFC 2136):** accepted only from the networks in `allow_update`, and with an allowed TSIG key when `require_tsig` or `allowed_tsig_keys` is set. They require `source = "database"`. Prerequisites are checked before any change. The update is one PostgreSQL transaction with the changed records, the next SOA serial and an audit event, and the reply is sent after the commit, so an update survives restarts and later API changes. An update that cannot be stored, or whose zone cannot be signed online, gets SERVFAIL and changes nothing. A CNAME or DNAME update record that conflicts with the data at its name is ignored and the rest of the update is applied. A DNAME added above existing names hides them until it is removed (RFC 6672).
- **DNSSEC signing:** off by default. With `[authoritative.dnssec]` `enabled = true`, zones are signed online with Ed25519 (algorithm 15, the default), ECDSA P-256 (algorithm 13) or RSA/SHA-256 with 2048-bit keys (algorithm 8), with NSEC3 (the default) or NSEC denial. The server publishes CDS and CDNSKEY, or the signal that asks the parent to remove the DS records ([how to turn DNSSEC off](./operations.md#turning-dnssec-off-for-a-zone)), re-signs before signatures expire, and guides [key and algorithm rollovers](./operations.md#changing-dnssec-keys): it shows the next step and refuses it until resolvers no longer need what it removes. RSA makes larger answers and takes longer to sign, and a zone is signed again at each change: choose it only when a registry or a validator needs it. `algorithm` is for zones that have no keys yet; a zone changes its algorithm with an algorithm rollover. Pre-signed DS, DNSKEY, RRSIG, NSEC and NSEC3 records can also be stored and served as they are. A management API change that would leave an active zone unsignable is refused with 409 `zone_signing_failed` and stores nothing.

```toml
[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"
```

## Encrypted transports

Listeners for DNS over TLS (RFC 7858), DNS over HTTPS (RFC 8484, HTTP/1.1 and HTTP/2, `GET` and `POST`) and DNS over QUIC (RFC 9250), built on `rustls` with no OpenSSL dependency. Each listener can select a certificate per server name (`sni_certs`) and reloads its certificates on `SIGHUP` or `rdns-control reload-tls`. The resolver can forward over DoT, DoH or DoQ (`dot_forwarders`, `doh_forwarders`, `doq_forwarders`) with certificate and name verification; multiple encrypted global transports fail over in order (`DoQ -> DoH -> DoT`) without falling back to plain DNS.

```toml
[listeners.tls]
addresses = ["0.0.0.0:853"]
cert = "/etc/rdns/tls/cert.pem"
key = "/etc/rdns/tls/key.pem"
```


## Management: one API, four clients

All four management interfaces share one versioned contract (`/api/v1`, OpenAPI 3.1 in `spec/openapi/api-v1.openapi.json`), strong `ETag` / `If-Match` optimistic concurrency, admin-only `Idempotency-Key` safe write retries (24-hour retention), exact-target delete confirmation (`confirm`), and append-only SHA-256 hash-chained PostgreSQL audit logging:

- **REST API**: authenticated JSON endpoints with constant-time multi-token RBAC (`admin` and `readonly` roles), `POST /api/v1/cache/flush`, `POST /api/v1/diagnostics/query`, `GET /api/v1/audit/verify`, machine-readable error codes, and `X-Request-Id` correlation.
- **CLI (`rdns-admin`)**: scriptable JSON CLI for zones, records, imports, exports, capabilities, health, runtime stats, cache flush, query diagnostics, and audit log/chain verification.
- **Sign-in and roles**: people sign in to the web UI through an OpenID Connect provider, with a role on the whole server or on single zones taken from their groups ([setup](operations.md#sign-in-with-an-identity-provider)). Two-factor authentication is the provider's. LDAP and SAML are not spoken directly; a provider such as Keycloak bridges them.
- **MCP server (`mcp/rdns_mcp.py`)**: stdio JSON-RPC adapter with strict input schema enforcement and single-send write retry safety.
- **Web UI (`ui/`)**: React + TypeScript console with English/Italian localization, cache flush and query diagnostics panels, keyboard/focus management, and automated axe-core checks for the WCAG 2.2 A and AA rules.

## RPZ filtering

Block, drop, pass through, or redirect domains via Response Policy Zones (QNAME exact and wildcard triggers). Startup fails closed by default (`fail_closed = true`) so malformed or missing policy files abort startup instead of running unprotected; reloads validate every file before swapping live state. Matching precedence (`precedence = "exact_first"` default or `"first_zone"`) and optional per-zone action overrides (`action_override = "nxdomain" | "nodata" | "passthru" | "drop"`) are explicitly configurable.

```toml
[rpz]
fail_closed = true
precedence = "exact_first"

[[rpz.zones]]
name = "rpz.local"
file = "/etc/rdns/rpz/blocklist.rpz"
# Optional: action_override = "drop"
```

## EDNS

DNS cookies (RFC 7873, RFC 9018), Extended DNS Errors (RFC 8914) and TCP keepalive (RFC 7828) are on by default. The resolver also uses cookies with the servers it queries over UDP and TCP; `[edns].cookies_enabled = false` turns them off on both sides. NSID (RFC 5001) and EDNS Client Subnet (RFC 7871) are off by default. With `[edns].ecs_enabled = true`, the server enforces strict query validation, forwards privacy-clamped ECS upstream with cache splitting and scope reuse, and supports optional `[[authoritative.ecs_views]]` subnet-aware `A`/`AAAA` answers.

## Sharded cache with serve-stale

256-shard concurrent cache built on `parking_lot::RwLock`. Cache hits take read locks only. Supports negative caching (RFC 2308), TTL upper-bound clamping (received TTLs are never raised), and RFC 8767 serve-stale.

When `max_entries` or `max_bytes` is reached, a new answer evicts the oldest entry of a shard, in constant time, so a full cache keeps admitting new names. With the defaults the byte budget is reached first: an answer with one address record is accounted at about 1.5 KB, so 256 MiB holds about 180,000 of them.

```toml
[cache]
max_entries = 1_000_000
max_bytes = 268_435_456
serve_stale = true
stale_max_ttl = 86400
stale_answer_ttl = 30
stale_response_timeout_ms = 1800
```

## Security hardening and rate limiting

- Sharded Response Rate Limiting (RRL) with configurable slip ratio, IPv4 `/24` and IPv6 `/56` aggregation, and trusted-source exemptions.
- Per-source concurrent TCP/DoT stream cap (`tcp_max_connections_per_ip`, aggregated by IPv4 host and IPv6 `/64` prefix) inside a shared 768-connection process budget.
- Privilege dropping after socket bind, symlink-safe `O_NOFOLLOW` PID file creation, post-drop background task startup, and platform sandboxing: FreeBSD Capsicum capability mode; Linux `PR_SET_NO_NEW_PRIVS`, `PR_SET_DUMPABLE=0` and, on kernels 5.13 and later, a Landlock ruleset that denies `execve` and filesystem writes outside the configured runtime paths, plus a `seccomp-bpf` denylist blocking high-risk syscalls on x86_64/aarch64; no OS sandbox on macOS.
- Fail-closed startup validation for API tokens (minimum 32 bytes), non-loopback metrics opt-in, and single-instance filesystem lock.

```toml
[security]
sandbox = true
rate_limit = 1000

[server]
user = "rdns"
group = "rdns"
```

## Observability and control CLI

- Bounded-cardinality Prometheus `/metrics` (`GET` and `HEAD` only; `405` on other methods).
- Opt-in redacted query logging (`query_log = false` by default, IPv4 `/24` and IPv6 `/48` client redaction, owner-only `0600` log file, bounded retention).
- Local Unix-socket control CLI (`rdns-control stats`, `flush-cache`, `flush-name`).

## Architecture boundaries

Module dependency boundaries are enforced in CI by `scripts/check_architecture_boundaries.py` (`ARCH-005`):

| Domain | Paths | Forbidden dependencies |
|---|---|---|
| Protocol primitives | `src/protocol/` | `api`, `auth`, `resolver`, `listener`, `rpz`, `cache`, `control`, `metrics`, `ui`, `mcp`, `sqlx`, `postgres` |
| DNSSEC | `src/dnssec/` | `api`, `auth`, `listener`, `control`, `metrics`, `ui`, `mcp`, `sqlx`, `postgres` |
| Cache & RPZ | `src/cache/`, `src/rpz/` | `api`, `auth`, `listener`, `control`, `ui`, `mcp`, `sqlx`, `postgres` |
| Recursive resolver | `src/resolver/` | `api`, `control`, `ui`, `mcp`, `sqlx`, `postgres` |
| Query listeners | `src/listener/` | `auth::database`, `sqlx`, `postgres` (query path answers strictly from memory) |
| Authoritative core | `src/auth/{zone,zone_parser,zone_tree,engine,catalog}.rs` | `api`, `resolver`, `listener`, `control`, `ui`, `mcp`, `sqlx`, `postgres` (persistence isolated to `src/auth/database.rs`) |
| Management clients | `src/bin/rdns_admin.rs`, `mcp/rdns_mcp.py`, `ui/src/` | Direct PostgreSQL drivers or `postgres://` connections (REST API only) |
