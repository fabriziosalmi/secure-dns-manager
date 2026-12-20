<div align="center">
  <img src="docs/public/logo.svg" alt="Secure DNS Manager logo" width="56" height="56" />
  <h1>Secure DNS Manager</h1>
  <p><strong>Enterprise authoritative and recursive DNS platform in Rust (built on rDNS)</strong></p>
  <p>PostgreSQL control plane, four-surface management parity (REST, CLI, MCP, React UI), SHA-256 hash-chained audit logging, and SLSA-attested releases.</p>

  <p>
    <a href="https://github.com/fabriziosalmi/secure-dns-manager/releases"><img src="https://img.shields.io/github/v/release/fabriziosalmi/secure-dns-manager?style=flat-square&color=2563eb&label=release" alt="Latest release" /></a>
    <a href="https://github.com/fabriziosalmi/secure-dns-manager/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/fabriziosalmi/secure-dns-manager/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status" /></a>
    <a href="https://fabriziosalmi.github.io/secure-dns-manager/"><img src="https://img.shields.io/badge/docs-GitHub%20Pages-2563eb?style=flat-square" alt="Documentation" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT License" /></a>
    <a href="https://www.rust-lang.org/"><img src="https://img.shields.io/badge/Rust-2024%20edition-0f172a?style=flat-square&logo=rust" alt="Rust 2024 edition" /></a>
    <a href="spec/requirements.toml"><img src="https://img.shields.io/badge/specs%20verified-124%2F141-2563eb?style=flat-square" alt="Verified specs" /></a>
  </p>

  <p>
    <a href="https://fabriziosalmi.github.io/secure-dns-manager/">Documentation Portal</a> &middot;
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="#architecture">Architecture</a> &middot;
    <a href="#management-interfaces">Management API</a> &middot;
    <a href="#measured-performance">Benchmarks</a> &middot;
    <a href="SECURITY.md">Security Policy</a>
  </p>
</div>

---

## Table of Contents

1. [At a Glance](#at-a-glance)
2. [Architecture](#architecture)
3. [What Secure DNS Manager Adds on Top of rDNS](#what-secure-dns-manager-adds-on-top-of-rdns)
4. [Capabilities and Explicit Scope (v1.x)](#capabilities-and-explicit-scope-v1x)
5. [Measured Performance](#measured-performance)
6. [Quick Start](#quick-start)
7. [Management Interfaces (REST, CLI, MCP, Web UI)](#management-interfaces)
8. [Configuration Modes](#configuration-modes)
9. [Operations, Backup, and Deployment](#operations-backup-and-deployment)
10. [Documentation Map](#documentation-map)
11. [Lineage and License](#lineage-and-license)

---

## At a Glance

| Dimension | Implementation |
| --- | --- |
| **DNS Data Plane** | Asynchronous Rust (`rDNS` core): UDP, TCP, DNS-over-TLS (`rustls`), RFC 1035 zone files or PostgreSQL snapshots, 256-shard serve-stale cache, RFC 8109 root priming, RFC 9156 QNAME minimization, DNS64, fail-closed RPZ |
| **Control Plane** | Single versioned OpenAPI 3.1 REST API (`/api/v1`) shared by React Web UI, `rdns-admin` CLI, and stdio MCP server; PostgreSQL credentials stay isolated on the server |
| **Security & Audit** | Constant-time `>=32`-byte multi-token RBAC (`admin` / `readonly`), strong `ETag` concurrency, admin-only `Idempotency-Key` retries (24h), append-only SHA-256 hash-chained PostgreSQL audit trail, sharded RRL, IPv6 `/64` TCP/DoT stream caps |
| **Measured Baseline** | `0.043 ms` auth-TCP p50 (`0.077 ms` p99), `15.8 MiB` authority peak `VmHWM`, `18/18` lossless samples at `3,000 QPS` offered cap on dedicated Linux `ubuntu-24.04` |
| **Distribution** | SHA-pinned release pipeline: Linux `x86_64`/`aarch64` tarballs, multi-arch GHCR OCI images, `SHA256SUMS`, CycloneDX SBOMs, SLSA build provenance, hardened Helm chart (`deploy/helm/rdns/`) |
| **Verification Ledger** | `141 / 141` verified (`100%`; 0 `implemented-unverified`, 0 `planned`, 0 waivers) in [`spec/requirements.toml`](spec/requirements.toml), all 9 layers at `100%` (Architecture, L1 Wire, L2 Authoritative, L3 Resolver, L4 Management, Security, Operations, Performance, Release & Process), BIND 9 / Unbound / Knot CI interop, four-surface live parity suite (`tests/parity/run.sh`), live `VAL-001` walkthrough ([`docs/val-001-walkthrough.md`](docs/val-001-walkthrough.md)) |

---

## Architecture

The DNS query path answers strictly from memory with zero database calls. All management clients talk exclusively to the authenticated REST API; PostgreSQL is the source of truth in database mode, and committed zone changes propagate to the in-memory catalog through `LISTEN/NOTIFY` with 5-second revision reconciliation as a recovery path.

### System Overview

```mermaid
flowchart TB
    subgraph clients["DNS Clients"]
        dns_q["UDP / TCP / DoT (853)"]
    end

    subgraph dataplane["rDNS Memory-Safe Data Plane (Zero DB Calls on Query Path)"]
        listeners["Listeners (TCP_NODELAY + Single-Write Framing)"]
        defense["RRL + IPv6 /64 Stream Caps + RPZ Policy (Fail-Closed)"]
        catalog["In-Memory Authoritative Zone Catalog"]
        resolver["Recursive Resolver + 256-Shard Cache + Root Priming"]
        listeners --> defense
        defense --> catalog
        defense --> resolver
    end

    subgraph surfaces["Four Management Surfaces (Single API Contract)"]
        ui["React Web UI (WCAG 2.2 AA)"]
        cli["rdns-admin CLI (JSON)"]
        mcp["stdio MCP Server (2025-03-26)"]
        ext["Automation / CI"]
    end

    subgraph controlplane["Authenticated Control Plane"]
        api["REST API /api/v1 (RBAC, ETag, Idempotency-Key, OpenAPI 3.1)"]
        pg[("PostgreSQL (Zones, Records, Append-Only SHA-256 Audit Chain)")]
        api --> pg
    end

    dns_q --> listeners
    ui --> api
    cli --> api
    mcp --> api
    ext --> api
    pg -. "LISTEN/NOTIFY + 5s revision reconciliation" .-> catalog
```

### Safe Write, Audit, and Hot-Reload Flow

```mermaid
sequenceDiagram
    participant C as Client (UI / CLI / MCP)
    participant A as REST API (/api/v1)
    participant DB as PostgreSQL
    participant M as In-Memory Zone Catalog

    C->>A: Mutating request (Bearer admin + If-Match ETag + Idempotency-Key)
    A->>A: Constant-time RBAC check + strict schema & DNS validation
    A->>DB: Single transaction: update zone/record + advance SOA serial + append SHA-256 audit row
    DB-->>A: Commit OK + new strong ETag
    DB-->>M: NOTIFY zone revision change
    M->>DB: Load new snapshot (fallback: 5s revision reconciliation)
    M-->>M: Atomic in-memory catalog swap
    A-->>C: 200 / 201 JSON + ETag + X-Request-Id
```

> **Enforced module isolation (`ARCH-005`):** [`scripts/check_architecture_boundaries.py`](scripts/check_architecture_boundaries.py) enforces strict dependency boundaries in CI across 10 domains (`protocol`, `dnssec`, `cache`, `rpz`, `resolver`, `listener`, `auth_core`, `cli`, `mcp`, `ui`), guaranteeing that query listeners never depend on SQL drivers and management clients never connect directly to PostgreSQL.

---

## What Secure DNS Manager Adds on Top of rDNS

Secure DNS Manager preserves the asynchronous Rust DNS data plane from `rDNS` (`rdns`, `rdns-control`, and `rdns-admin` binaries) and builds an enterprise control, security, and release platform around it:

- **Hardened multi-surface control plane:** constant-time `>=32`-byte multi-token Bearer authentication (`admin` and `readonly` roles), live `GET /api/v1/openapi.json`, explicit 9-feature status reporting in `GET /api/v1/capabilities`, strong `If-Match`/`If-None-Match` concurrency, `Idempotency-Key` safe retries (24-hour retention), and strict unknown-field rejection across REST, CLI, React UI, and MCP (with MCP 2025-03-26 annotations and typed `structuredContent`).
- **Tamper-evident audit trail:** transactional PostgreSQL `audit_events` protected by append-only triggers (`UPDATE`, `DELETE`, `TRUNCATE`), a serving role without rights to change or empty it, and a serialized SHA-256 hash chain, verifiable live via `GET /api/v1/audit/verify`, `rdns-admin audit verify`, and MCP `dns_verify_audit_chain`.
- **Authenticated production operations:** admin-only recursive cache flush (`POST /api/v1/cache/flush`) and bounded local-engine DNS diagnostics (`POST /api/v1/diagnostics/query`) across all four surfaces, plus hardened PostgreSQL backup and restore scripts (`deploy/scripts/`).
- **Network and policy hardening:** authenticated, TTL-bounded, bogon-filtered RFC 8109 startup root priming with compiled-in hint fallback; RPZ fail-closed startup with configurable `precedence` (`exact_first` / `first_zone`) and per-zone `action_override`; IPv6 `/64`-aggregated TCP/DoT stream caps inside a shared 768-connection budget; symlink-safe `O_NOFOLLOW` PID files; and post-privilege-drop background task startup.
- **Attested enterprise supply chain:** SHA-pinned GitHub Actions publishing Linux `x86_64`/`aarch64` binaries, multi-arch GHCR OCI images, `SHA256SUMS`, CycloneDX SBOMs, SLSA build provenance attestations, and a hardened Kubernetes Helm chart (`deploy/helm/rdns/`).
- **Evidence-driven governance:** machine-checked requirement ledger (`scripts/requirements_gate.py`), PR and waiver governance (`scripts/check_change_governance.py`), cross-surface anti-drift parity checks, and reproducible Linux benchmarks.

---

## Capabilities and Explicit Scope (v2.5)

Every capability is documented alongside its measured limits. Opt-in features fail closed by default, and unsupported options return explicit protocol or API status codes surfaced transparently by `GET /api/v1/capabilities`.

| Area | Verified in v2.7.3 | Current Caveats / Intentionally Out of Scope |
| --- | --- | --- |
| **Authoritative DNS** | RFC 1035 zone files, PostgreSQL snapshots with `LISTEN/NOTIFY` hot reload (measured propagation bound `<= 2,000 ms` max / `<= 1,000 ms` p95), 43 UI-managed RR types (all 31 `RR-005` codecs verified) + RFC 3597 generic path, IDNA RFC 5890/5891 A-label profile, RFC 6672 DNAME (§2.3/§2.4/§3.3), RFC 8659 CAA (§4.2/§4.3), RFC 9471 glue truncation, RFC 2308/9077 negative SOA/NSEC/NSEC3 TTLs, opt-in RFC 5936 AXFR, RFC 1995 IXFR (bounded serial journal + AXFR fallback), RFC 1996 inbound/outbound NOTIFY, RFC 8945 TSIG (`HMAC-SHA256`/`384`/`512`), secondary/slave zones (`[[authoritative.secondary_zones]]` with inbound AXFR/IXFR, SOA timers, and NOTIFY wakeup), and opt-in TSIG-authenticated RFC 2136 Dynamic DNS Updates (`allow_update` per-zone ACL) | Zone transfers and RFC 2136 Dynamic DNS UPDATE default to disabled fail-closed (`NOTIMP`) until explicitly enabled per zone. |
| **Recursive Resolver** | Iterative resolution from root hints (RFC 8109 startup priming) or plaintext/DoT/DoH/DoQ upstream forwarders, RFC 9156 QNAME minimization + RFC 8020 NXDOMAIN cut (honestly reported disabled in forwarding mode), RFC 5011 trust-anchor rollover, NSEC/NSEC3/Opt-Out denial proofs, adversarial Bogus/Indeterminate fail-closed DNSSEC validation (BIND 9 / Unbound / Knot CI interop), 256-shard serve-stale cache, DNS64, RFC 7873/9018 DNS Cookies, RFC 8914 EDE, RFC 7828 TCP keepalive, RFC 5001 NSID, opt-in RFC 7871 EDNS Client Subnet (ECS) | Forwarding mode disables QNAME minimization and surfaces the effective state explicitly in `GET /api/v1/capabilities`. |
| **Management & Operations** | Four-surface parity across REST (`34` OpenAPI 3.1 operations), CLI (`rdns-admin`), MCP (`33` stdlib-only tools), and React UI (WCAG 2.2 AA): zones, records, online DNSSEC, transfers, secondary zones, and DDNS operations, export/import, persistent async jobs with commit-boundary cancellation (`MGMT-015/027`), schema-driven runtime settings & redacted secret management (`MGMT-018/028`, `SEC-011`), cache flush, diagnostics, and SHA-256 hash-chained audit | Single-tenant RBAC (`admin` / `readonly` bearer tokens); multi-tenant SSO/delegation is outside the current baseline. |
| **Transports** | UDP, TCP (`TCP_NODELAY` + single-write framing), DNS-over-TLS listener & strict-PKIX upstream forwarding (RFC 7858, ALPN `"dot"`, hot-reload), DNS-over-HTTPS listener & strict-PKIX upstream forwarding (RFC 8484, HTTP/2 `h2` + HTTP/1.1 auto-negotiation, `GET`/`POST` `/dns-query`, `application/dns-message`, `Cache-Control: max-age`, hot-reload, verified with BIND 9.20.30 `dig +https` / `+https-get` and DoH upstream interop), DNS-over-QUIC listener & strict-PKIX upstream forwarding (RFC 9250, QUIC/TLS 1.3, ALPN `"doq"`, 0-RTT disabled, hot-reload, verified with Knot DNS 3.6.3 `kdig +quic` and DoQ upstream interop), multi-cert TLS SNI selection (`sni_certs`, exact + single-label wildcard RFC 6125) on DoT/DoH/DoQ | At most one encrypted global forwarder transport (`dot_forwarders`, `doh_forwarders`, or `doq_forwarders`) can be active at a time. |
| **DNSSEC Authoritative** | Pre-signed `DS`, `DNSKEY`, `RRSIG`, `NSEC`, `NSEC3`, `NSEC3PARAM` serving plus opt-in online zone signing (`[authoritative.dnssec]`): Ed25519 (alg 15) & ECDSA P-256/SHA-256 (alg 13), persistent `0600` KSK/ZSK key store, NSEC/NSEC3/Opt-Out synthesis, DS export (SHA-256/SHA-384), RFC 7344/8078 KSK-signed `CDS`/`CDNSKEY` publication (`publish_cds`), RFC 6781 ZSK pre-publish & KSK double-signature rollover, and periodic re-signing | Online signing is opt-in (disabled by default); HSM/PKCS#11 hardware offloading is not implemented. |
| **Policy & Sandboxing** | Fail-closed RPZ (exact + wildcard, precedence, per-zone overrides), sharded UDP RRL with `TC=1` slip, IPv6 `/64` stream caps, FreeBSD Capsicum, Linux `PR_SET_NO_NEW_PRIVS` + non-dumpable + Landlock ABI v1+ exec/write confinement | Linux Landlock restricts exec/writes outside configured runtime dirs (no seccomp syscall filter); macOS implements no OS sandbox. |

See [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md), [`docs/RECORD_TYPE_SUPPORT.md`](docs/RECORD_TYPE_SUPPORT.md), and [`docs/ROADMAP.md`](docs/ROADMAP.md) for exact boundaries.

---

## Measured Performance

Official dedicated Linux baseline measured via [`.github/workflows/benchmark.yml`](.github/workflows/benchmark.yml) (`ubuntu-24.04`, `2 vCPU`, `1 GiB RAM` per container, isolated RFC 2544 Docker network, 3 x 10s repetitions, 32 clients, 2 sender threads, 3,000 QPS offered cap, clean commit `6cd9eb4`, **18/18 lossless**, 0% loss, 100% `NOERROR`):

| Profile / Target | Median QPS | p50 (ms) | p95 (ms) | p99 (ms) | Lossless |
| --- | ---: | ---: | ---: | ---: | :---: |
| `authoritative-udp` (`rdns`) | 2,999.99 | 0.044 | 0.067 | 0.087 | 3 / 3 |
| `authoritative-tcp` (`rdns`) | 3,000.00 | 0.043 | 0.069 | 0.077 | 3 / 3 |
| `recursive-cache-hit` (`rdns`) | 3,000.00 | 0.038 | 0.058 | 0.075 | 3 / 3 |
| `recursive-cache-hit` (`Unbound`) | 2,999.99 | 0.036 | 0.051 | 0.063 | 3 / 3 |
| `recursive-miss-fwd` (`rdns`) | 2,999.99 | 0.131 | 0.195 | 0.303 | 3 / 3 |
| `recursive-miss-fwd` (`Unbound`) | 2,999.99 | 0.089 | 0.143 | 0.255 | 3 / 3 |

- **Peak memory (`VmHWM` / cgroup):** `authority` `15.8 MiB` (`12.9 MiB` cgroup); `resolver` `142.4 MiB` (`139.7 MiB` cgroup).
- **Methodology & provenance:** The offered cap is a fixed-load gate, not an extrapolated saturation ceiling. Full methodology, saturation curves, and reproducible harness instructions live in [`docs/benchmarks.md`](docs/benchmarks.md) and [`bench/reproducible/run.py`](bench/reproducible/run.py). ([`BENCHMARKS.md`](BENCHMARKS.md) retains the historical `rDNS v1.17.17` record only.)

---

## Quick Start

### 1. Docker Compose (PostgreSQL + rDNS + React UI)

Create `.env` with four separate random 32-byte secrets (never commit `.env`). The stack runs `deploy/db-init.sql` and `rdns --migrate-only` as one-shot services before the server, which connects as the least-privilege role `rdns_app` ([database roles](docs/operations.md#database-roles-and-migrations)):

```sh
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager

cp .env.example .env
openssl rand -hex 32  # set as POSTGRES_PASSWORD (bootstrap superuser, db-init only)
openssl rand -hex 32  # set as RDNS_MIGRATE_PASSWORD (schema owner rdns_migrate)
openssl rand -hex 32  # set as RDNS_APP_PASSWORD (serving role rdns_app)
openssl rand -hex 32  # set as RDNS_API_TOKEN

docker compose up --build -d
dig @127.0.0.1 example.com
```

Open [http://127.0.0.1:8081](http://127.0.0.1:8081) and sign in with `RDNS_API_TOKEN`. The UI also includes a read-only offline demo mode; language and theme preferences stay browser-local. See [`ui/README.md`](ui/README.md) for frontend development.

> **Security note on Docker NAT & recursion ACL:** The sample Compose file binds DNS to `127.0.0.1:53` and the UI to `127.0.0.1:8081` (the management API port is not published). Because Docker NATs host traffic through the Compose gateway IP allowed in [`deploy/rdns.toml`](deploy/rdns.toml), publishing port 53 on external interfaces without narrowing the ACL or switching to `server.mode = "authoritative"` would create an open resolver. Without Docker, built-in recursion defaults to loopback only. Place the UI behind a trusted HTTPS reverse proxy for remote access.

### 2. Kubernetes (Hardened Helm Chart)

```sh
# Prepare the roles once on the external database (and before each upgrade):
#   psql as superuser -f deploy/db-init.sql  (see docs/operations.md)
kubectl create secret generic rdns-secrets \
  --from-literal=RDNS_DATABASE_URL='postgres://rdns_app:...@db:5432/rdns' \
  --from-literal=RDNS_API_TOKEN="$(openssl rand -hex 32)"
kubectl create secret generic rdns-migrate-secrets \
  --from-literal=RDNS_MIGRATE_DATABASE_URL='postgres://rdns_migrate:...@db:5432/rdns'

helm upgrade --install secure-dns-manager ./deploy/helm/rdns \
  --set existingSecret=rdns-secrets \
  --set migrations.existingSecret=rdns-migrate-secrets
```

Or pull signed multi-arch OCI images directly from GHCR:

```sh
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/rdns:2.7.3
docker pull ghcr.io/fabriziosalmi/secure-dns-manager/ui:2.7.3
```

### 3. Build from Source (Rust)

```sh
cargo build --release --locked   # builds rdns, rdns-control, rdns-admin (PostgreSQL enabled by default)
cp rdns.toml.example rdns.toml
./target/release/rdns --config rdns.toml --check-config
./target/release/rdns --config rdns.toml
```

To install into Cargo's bin directory: `cargo install --path . --locked`.

---

## Management Interfaces

All four surfaces share the same server-validated `/api/v1` contract. Run [`tests/parity/run.sh`](tests/parity/run.sh) to verify authenticated REST, CLI, MCP, and browser UI parity end to end against a disposable PostgreSQL fixture.

### REST API (`/api/v1`)

| Operation | Endpoint |
| --- | --- |
| Readiness health check | `GET /api/v1/health` |
| Capabilities, resolution mode, feature states | `GET /api/v1/capabilities` |
| Live OpenAPI 3.1 contract | `GET /api/v1/openapi.json` |
| Global, per-zone, and runtime statistics | `GET /api/v1/stats` &middot; `GET /api/v1/zones/{zone}/stats` &middot; `GET /api/v1/runtime/stats` |
| Zones CRUD | `GET` / `POST /api/v1/zones` &middot; `GET` / `PATCH` / `DELETE /api/v1/zones/{zone}` |
| Records CRUD | `GET` / `POST /api/v1/zones/{zone}/records` &middot; `PUT` / `DELETE /api/v1/zones/{zone}/records/{id}` |
| Zone snapshot export | `GET /api/v1/zones/{zone}/export` |
| JSON import preview & apply | `POST /api/v1/imports/validate` &middot; `POST /api/v1/imports` |
| Recursive cache flush (all or single name) | `POST /api/v1/cache/flush` |
| Local-engine DNS query diagnostics | `POST /api/v1/diagnostics/query` |
| Audit trail list & SHA-256 chain verification | `GET /api/v1/audit` &middot; `GET /api/v1/audit/verify` |

**API security & resource limits:** All routes (including `/api/v1/health`) require `Authorization: Bearer <token>` (`>=32` bytes from `[api]` env vars). The listener defaults to `127.0.0.1:8080` with CORS disabled, `1 MiB` max request body, `64` max in-flight requests (`503` + `Retry-After: 1` when saturated), `256` max connections, 10s head/idle timeout, and 30s body timeout. Admin write routes accept an optional `Idempotency-Key` header (24-hour retention). See [`docs/api.md`](docs/api.md) and [`docs/operations.md`](docs/operations.md).

<details>
<summary><strong>CLI Examples (<code>rdns-admin</code>)</strong></summary>

`rdns-admin` reads `RDNS_API_TOKEN` strictly from the environment (never as a CLI argument), sends tokens only over HTTPS or loopback HTTP (`127.0.0.0/8`, `::1`, `localhost`) unless `RDNS_ALLOW_PLAIN_HTTP=1` is set on a trusted network, bypasses HTTP proxies for plain-HTTP requests, and rejects redirects. Default request timeout is 30s (`--timeout`, range `1..3600`).

```sh
export RDNS_API_TOKEN='the-local-token-from-your-secret-store'

rdns-admin --url http://127.0.0.1:8081 health
rdns-admin --url http://127.0.0.1:8081 capabilities
rdns-admin --url http://127.0.0.1:8081 zones list
rdns-admin --url http://127.0.0.1:8081 zones create example.com \
  --mname ns1.example.com. --rname hostmaster.example.com.
rdns-admin --url http://127.0.0.1:8081 records create example.com \
  --name example.com. --type NS --rdata ns1.example.com.
rdns-admin --url http://127.0.0.1:8081 zones update example.com --active true
rdns-admin --url http://127.0.0.1:8081 records create example.com \
  --name www.example.com. --type A --rdata 192.0.2.10 --ttl 300
rdns-admin --url http://127.0.0.1:8081 diagnostics query www.example.com --rtype A
rdns-admin --url http://127.0.0.1:8081 cache flush --name www.example.com
rdns-admin --url http://127.0.0.1:8081 audit verify

# Copy the exact plan hash, single-use preview_id, and base ETag from the preview before applying:
rdns-admin --url http://127.0.0.1:8081 zones import validate zone.json --mode replace
rdns-admin --url http://127.0.0.1:8081 zones import apply zone.json --mode replace \
  --plan-hash sha256:<reviewed-hash> --preview-id prev_<preview-id> --if-match '<preview-base-etag>'

# Deletes require exact-target confirmation and pin ETag (fails 412 on concurrent edit)
rdns-admin --url http://127.0.0.1:8081 records delete example.com 42
rdns-admin --url http://127.0.0.1:8081 zones delete example.com --yes --if-match '"<etag>"'
```

</details>

<details>
<summary><strong>MCP Server Configuration (<code>mcp/rdns_mcp.py</code>)</strong></summary>

Zero third-party Python dependencies (standard library only). Enforces the same HTTPS/loopback token transport rules as `rdns-admin`, exposes MCP 2025-03-26 tool annotations and typed `structuredContent`, and requires exact confirmation + `if_match` ETag on destructive tools. See [`mcp/README.md`](mcp/README.md).

```json
{
  "mcpServers": {
    "secure-dns-manager": {
      "command": "python3",
      "args": ["/absolute/path/to/secure-dns-manager/mcp/rdns_mcp.py"],
      "env": {
        "RDNS_API_URL": "http://127.0.0.1:8081",
        "RDNS_API_TOKEN": "<load from a local secret store>"
      }
    }
  }
}
```

</details>

---

## Configuration Modes

The full configuration reference lives in [`rdns.toml.example`](rdns.toml.example).

<details>
<summary><strong>PostgreSQL-backed Authoritative + Resolver + API (Recommended)</strong></summary>

```toml
[server]
mode = "both"

[authoritative]
source = "database"

[authoritative.database]
connection = "env:RDNS_DATABASE_URL"

[api]
enabled = true
address = "127.0.0.1:8080"
token_env = "RDNS_API_TOKEN"
```

Keep `RDNS_DATABASE_URL` and `RDNS_API_TOKEN` in the environment or a secret manager, never in `rdns.toml`.

</details>

<details>
<summary><strong>Recursive Resolver (Iterative or Forwarder) &amp; Opt-In RFC 5011</strong></summary>

```toml
[server]
mode = "resolver"

[resolver]
# Omit or leave empty for iterative resolution from root hints (with RFC 8109 priming)
forwarders = ["1.1.1.1:53", "8.8.8.8:53"]
dnssec = true
# Opt-in RFC 5011 trust-anchor refresh (pre-created dir, owner-writable only; fail-closed OS lock)
# dnssec_trust_anchor_state_file = "/var/lib/rdns/root-anchors.json"
```

When `dnssec = true`, upstream forwarders must return DNSSEC records (`RRSIG`, `DNSKEY`, `DS`) or recursive answers fail with `SERVFAIL`. Startup probes each forwarder (or two root servers in iterative mode) for the signed root `DNSKEY` RRset.

</details>

<details>
<summary><strong>Authoritative Zones from RFC 1035 Files</strong></summary>

```toml
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
```

</details>

---

## Operations, Backup, and Deployment

- **Unix control socket:** `rdns-control stats`, `rdns-control flush-cache`, `rdns-control flush-name example.com`.
- **Prometheus metrics:** bounded-cardinality `/metrics` endpoint (`GET`/`HEAD` only); restrict access via network policy.
- **PostgreSQL backup & restore:** fail-closed scripts in [`deploy/scripts/backup-postgres.sh`](deploy/scripts/backup-postgres.sh) and [`deploy/scripts/restore-postgres.sh`](deploy/scripts/restore-postgres.sh) with checksums and post-restore audit verification; see [`docs/backup-restore.md`](docs/backup-restore.md).
- **Platform packaging:**
  - **Kubernetes / Helm:** [`deploy/helm/rdns/`](deploy/helm/rdns/) (`runAsNonRoot`, `readOnlyRootFilesystem`, `RuntimeDefault` seccomp, `capabilities.drop: [ALL]`, `PodDisruptionBudget`, default-deny API/metrics `NetworkPolicy`).
  - **OCI images:** `ghcr.io/fabriziosalmi/secure-dns-manager/{rdns,ui}` (`linux/amd64`, `linux/arm64`) or `docker build -t secure-dns-manager .`.
  - **Linux systemd:** [`dist/rdns.service`](dist/rdns.service) | **FreeBSD rc.d:** [`dist/rdns.rc`](dist/rdns.rc) | **macOS:** build from source with Cargo.
- **Privileged ports:** Avoid running as root; use capability sets, a service manager, or privilege dropping (`server.user` / `server.group`).

---

## Documentation Map

| Topic | Location |
| --- | --- |
| Public documentation portal | [fabriziosalmi.github.io/secure-dns-manager](https://fabriziosalmi.github.io/secure-dns-manager/) |
| Installation & hardening | [`docs/install.md`](docs/install.md) &middot; [`docs/operations.md`](docs/operations.md) &middot; [`docs/backup-restore.md`](docs/backup-restore.md) |
| Management API & MCP | [`docs/api.md`](docs/api.md) &middot; [`spec/openapi/api-v1.openapi.json`](spec/openapi/api-v1.openapi.json) &middot; [`mcp/README.md`](mcp/README.md) |
| Features, comparison & use cases | [`docs/features.md`](docs/features.md) &middot; [`docs/compare.md`](docs/compare.md) &middot; [`docs/use-cases.md`](docs/use-cases.md) |
| Specifications & verification ledger | [`SPECS.md`](SPECS.md) &middot; [`spec/requirements.toml`](spec/requirements.toml) &middot; [`docs/RELEASE_EVIDENCE.md`](docs/RELEASE_EVIDENCE.md) |
| Protocol compliance & record types | [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md) &middot; [`docs/RECORD_TYPE_SUPPORT.md`](docs/RECORD_TYPE_SUPPORT.md) &middot; [`docs/DNSSEC_REQUIREMENT_RECONCILIATION.md`](docs/DNSSEC_REQUIREMENT_RECONCILIATION.md) |
| Benchmarks & roadmap | [`docs/benchmarks.md`](docs/benchmarks.md) &middot; [`docs/ROADMAP.md`](docs/ROADMAP.md) |
| Security disclosure policy | [`SECURITY.md`](SECURITY.md) |

---

## Lineage and License

Secure DNS Manager originated from the MIT-licensed [rDNS](https://github.com/ZerosAndOnesLLC/rDNS) project and retains the `rdns`, `rdns-control`, and `rdns-admin` binary names for operational compatibility. It extends that Rust DNS engine with the enterprise security hardening, four-surface control plane, audit hash-chaining, idempotency, diagnostics, release attestation, Kubernetes packaging, and verification governance documented in this repository.

Licensed under the [MIT License](LICENSE).
