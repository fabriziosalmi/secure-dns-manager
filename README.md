# Secure DNS Manager

[![Latest release](https://img.shields.io/github/v/release/fabriziosalmi/secure-dns-manager?label=release)](https://github.com/fabriziosalmi/secure-dns-manager/releases)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/Rust-2024%20edition-orange?logo=rust)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20FreeBSD%20%7C%20macOS-informational)](#operations-and-deployment)

**Secure DNS Manager is an enterprise-focused authoritative and recursive DNS platform written in Rust with a shared PostgreSQL control plane.** It builds on the `rDNS` Rust DNS engine (`rdns`, `rdns-control`, and `rdns-admin` binaries) and extends it into a hardened, operationally complete platform with multi-surface management, role-based access control, tamper-evident audit logging, idempotent writes, authenticated operational diagnostics, and automated supply-chain release pipelines.

The management REST API is the single control plane shared by the React web UI, the `rdns-admin` CLI, and the stdio MCP server. PostgreSQL credentials remain isolated on the server; clients authenticate with scoped bearer tokens (`admin` or `readonly`) against one consistent, server-validated contract.

See [`SPECS.md`](SPECS.md) for the full requirement specification and [`spec/requirements.toml`](spec/requirements.toml) for the machine-checked verification ledger. Current protocol coverage and caveats remain in [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md) and [`docs/ROADMAP.md`](docs/ROADMAP.md).

- Documentation site: [fabriziosalmi.github.io/secure-dns-manager](https://fabriziosalmi.github.io/secure-dns-manager/)
- Source and releases: [github.com/fabriziosalmi/secure-dns-manager](https://github.com/fabriziosalmi/secure-dns-manager)
- Security policy and coordinated disclosure: [`SECURITY.md`](SECURITY.md)
- License: [MIT](LICENSE)

## What Secure DNS Manager adds on top of rDNS

Secure DNS Manager preserves the asynchronous Rust DNS data plane from `rDNS` (UDP/TCP/DoT listeners, authoritative zone serving, iterative/forwarding recursion, RPZ, and cache store) and adds the enterprise control, security, and distribution layer around it:

- **Hardened multi-surface control plane:** constant-time `>=32`-byte multi-token Bearer authentication with `admin` and `readonly` RBAC, `If-Match` / `If-None-Match` optimistic concurrency, `Idempotency-Key` safe write retries with 24-hour retention, strict unknown-field rejection, and redacted server-side error logging across REST API, `rdns-admin` CLI, React web UI, and stdio MCP server.
- **Tamper-evident audit trail:** transactional PostgreSQL `audit_events` protected by an append-only database trigger and a serialized SHA-256 hash chain, verifiable via `GET /api/v1/audit/verify`, `rdns-admin audit verify`, and MCP `dns_verify_audit_chain`.
- **Authenticated production operations:** admin-only recursive cache flush (`POST /api/v1/cache/flush`) and bounded local-engine DNS query diagnostics (`POST /api/v1/diagnostics/query`) across REST, CLI, MCP, and UI, plus capability introspection (`GET /api/v1/capabilities`) exposing active resolution mode (`iterative` vs `forwarder`).
- **Network and resolver hardening:** authenticated, TTL-bounded, bogon-filtered RFC 8109 startup root priming with automatic fallback to compiled-in hints; IPv6 `/64`-aggregated per-source TCP/DoT stream caps (`tcp_max_connections_per_ip`) inside a shared 768-connection process budget; symlink-safe `O_NOFOLLOW` PID file creation; and post-privilege-drop background task startup.
- **Enterprise release and deployment packaging:** SHA-pinned GitHub Actions CI, benchmark, docs, and release workflows producing Linux `x86_64`/`aarch64` binaries, multi-arch GHCR OCI images (`ghcr.io/fabriziosalmi/secure-dns-manager`), `SHA256SUMS`, CycloneDX SBOMs, and SLSA build provenance attestations, alongside a hardened Kubernetes Helm chart (`deploy/helm/rdns/`) and verified systemd/Compose hardening profiles.
- **Evidence-driven verification and governance:** automated requirement ledger gate (`scripts/requirements_gate.py`), structured waiver and PR governance gates (`scripts/check_change_governance.py`), four-surface parity harness (`tests/parity/run.sh`), and a VitePress documentation portal published via GitHub Pages.

## Core capabilities

- **Recursive DNS:** iterative resolution from root hints (with RFC 8109 startup priming) or forwarding to configured upstream resolvers. DNSSEC validation is implemented for a defined subset of positive, negative, wildcard, and CNAME-linked answers; interoperability and adversarial coverage remain incomplete, so this is not a complete validating-resolver claim.
- **Authoritative DNS:** serve zones from RFC 1035 zone files or PostgreSQL snapshots with `LISTEN/NOTIFY` reloads and five-second revision reconciliation (the five-second interval is configured; its end-to-end propagation bound still requires a disposable-database integration measurement).
- **Combined mode and transport security:** operate as both recursive resolver and authoritative server in one process, with optional DNS-over-TLS, Response Policy Zone (RPZ) filtering, per-source rate limiting, sharded UDP RRL with `TC=1` slip, and per-source TCP/DoT stream caps.
- **Operations and sandboxing:** Prometheus metrics (`/metrics`), Unix control socket (`rdns-control`), privilege dropping, and platform-specific sandboxing (FreeBSD applies Capsicum capability mode; Linux applies `PR_SET_NO_NEW_PRIVS` and non-dumpable, with no seccomp and no Landlock; macOS and other platforms implement no sandboxing).
- **Portable implementation:** asynchronous Rust service with Linux, FreeBSD, and macOS support.

## Historical performance evidence

[`BENCHMARKS.md`](BENCHMARKS.md) records a historical cached-query comparison for rDNS v1.17.17 and Unbound 1.19. It is not a measurement of the current source tree or a general performance guarantee. Reproducible current-build measurements run through [`bench/reproducible/run.py`](bench/reproducible/run.py) and the dedicated Linux workflow [`.github/workflows/benchmark.yml`](.github/workflows/benchmark.yml), which record Git revision, binary digest, pinned container environment, and interleaved raw samples.

## Quick start

### Build from source

Install a Rust toolchain that supports the edition and dependencies declared in [`Cargo.toml`](Cargo.toml), then build the server and management binaries:

```sh
git clone https://github.com/fabriziosalmi/secure-dns-manager.git
cd secure-dns-manager
cargo build --release --locked
```

This builds `rdns`, `rdns-control`, and `rdns-admin`. The PostgreSQL backend is enabled by default. To install the binaries into Cargo's bin directory:

```sh
cargo install --path . --locked
```

### Run a local resolver

Start from the example configuration and review its listener and security settings before binding to network interfaces:

```sh
cp rdns.toml.example rdns.toml
./target/release/rdns --config rdns.toml --check-config
./target/release/rdns --config rdns.toml
```

The example configuration documents resolver, authoritative, TLS, RPZ, logging, and control-socket options. An empty `forwarders` list selects iterative recursive resolution from root hints; set explicit upstream addresses to use forwarding mode. DNSSEC validation is partial and broader interoperability is unverified; do not rely on `rdns` as a complete validating resolver.

For authoritative service from zone files, set `server.mode = "authoritative"` or `"both"`, configure `authoritative.source = "zone-files"`, and set the zone directory. The complete configuration reference is [`rdns.toml.example`](rdns.toml.example).

## PostgreSQL management stack

The Compose stack runs PostgreSQL, `rdns`, and the React web UI. The sample binds the UI to `127.0.0.1:8081`; it does not publish the management API port. DNS is published on `127.0.0.1:53` only. Behind Docker's NAT every client reaches `rdns` from the Compose network's private gateway address, which the sample recursion ACL in [`deploy/rdns.toml`](deploy/rdns.toml) must allow for host queries to work; the ACL therefore cannot distinguish other clients from the host, and publishing port 53 on other interfaces would create an open resolver for every network that reaches the machine. To serve other hosts, publish a specific address in a Compose override and either narrow the ACL to addresses `rdns` actually sees or run `server.mode = "authoritative"`. Without Docker, the built-in recursion default is loopback only.

Create a local `.env` file and set two separate random values of at least 32 bytes:

```sh
cp .env.example .env
openssl rand -hex 32  # use one value for POSTGRES_PASSWORD
openssl rand -hex 32  # use a different value for RDNS_API_TOKEN
```

Uncomment and set both values in `.env`, then start the stack:

```sh
docker compose up --build -d
```

Open [http://127.0.0.1:8081](http://127.0.0.1:8081) and enter the API token on the sign-in screen. For remote access, place the UI behind a trusted HTTPS reverse proxy. Keep `.env` out of version control and use a secret manager for managed deployments.

The UI also offers a read-only demo that uses sample data and does not call the API. UI language and theme preferences are browser-local; they do not change server settings. See [`ui/README.md`](ui/README.md) for local UI development.

## Management interfaces

The REST API is the canonical management contract. Zone, record, cache, diagnostic, and audit operations in the UI, CLI, and MCP server use the same API endpoints and server-side validation. See the current operation matrix in [`docs/operations.md`](docs/operations.md).

To verify authenticated REST, CLI, MCP, and browser UI operations against one disposable PostgreSQL fixture, run [`tests/parity/run.sh`](tests/parity/run.sh). It creates and removes its own temporary Compose resources.

| Operation | Endpoint |
| --- | --- |
| Readiness health check | `GET /api/v1/health` |
| Server capabilities and resolution mode | `GET /api/v1/capabilities` |
| Runtime metrics and cache stats | `GET /api/v1/runtime/stats` |
| List or create zones | `GET` / `POST /api/v1/zones` |
| Read, update, or delete a zone | `GET` / `PATCH` / `DELETE /api/v1/zones/{zone}` |
| List or create records | `GET` / `POST /api/v1/zones/{zone}/records` |
| Update or delete a record | `PUT` / `DELETE /api/v1/zones/{zone}/records/{id}` |
| Export a zone snapshot | `GET /api/v1/zones/{zone}/export` (`rdns-admin zones export`, MCP `dns_export_zone`) |
| Preview and apply a JSON zone import | `POST /api/v1/imports/validate` / `POST /api/v1/imports` (`rdns-admin zones import`, MCP `dns_validate_import` / `dns_start_import`) |
| Flush recursive cache (all or single name) | `POST /api/v1/cache/flush` (`rdns-admin cache flush`, MCP `dns_flush_cache`) |
| Run local-engine DNS diagnostics | `POST /api/v1/diagnostics/query` (`rdns-admin diagnostics query`, MCP `dns_query_diagnostics`) |
| List or verify tamper-evident audit chain | `GET /api/v1/audit` / `GET /api/v1/audit/verify` (`rdns-admin audit`, MCP `dns_list_audit_events` / `dns_verify_audit_chain`) |

All management routes, including readiness health, require `Authorization: Bearer <token>`. Tokens are read from the environment variables configured under `[api]` and must contain at least 32 bytes. The API defaults to `127.0.0.1:8080`; use a trusted TLS proxy for remote access. CORS is not enabled.

Request bodies are limited to 1 MiB. The API admits at most 64 in-flight requests; excess requests receive `503 Service Unavailable` with `Retry-After: 1` and are not queued in the application request layer. The listener holds at most 256 connections and closes one whose request head does not arrive within 10 seconds (also the idle timeout between requests) or whose authenticated body does not arrive within 30 seconds; see [`docs/api.md`](docs/api.md). Admin write routes also accept an optional `Idempotency-Key` header for safe retries with 24-hour retention.

### CLI

`rdns-admin` reads `RDNS_API_TOKEN` from its environment. It does not accept the token as a command-line argument. It sends the token only over HTTPS, or over plain HTTP to a loopback address (`127.0.0.0/8`, `::1`, or `localhost`); any other `http://` URL is refused before a request is made unless `RDNS_ALLOW_PLAIN_HTTP=1` is set for a trusted network, a plain-HTTP request never goes through an HTTP proxy from the environment, and a redirect is reported as a failure instead of being followed. The MCP adapter applies the same rules. For the Compose example, the UI's same-origin proxy exposes the API at port 8081:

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
rdns-admin --url http://127.0.0.1:8081 zones import validate zone.json --mode replace
# Copy the exact plan hash and base ETag from the preview before applying:
rdns-admin --url http://127.0.0.1:8081 zones import apply zone.json --mode replace \
  --plan-hash sha256:<reviewed-hash> --if-match '<preview-base-etag>'
# Deletes prompt for confirmation and pin the ETag read before the prompt:
rdns-admin --url http://127.0.0.1:8081 records delete example.com 42
# For scripts or unattended use, pass --yes and optionally --if-match:
rdns-admin --url http://127.0.0.1:8081 zones delete example.com --yes --if-match '"<etag>"'
```

Import supports canonical Secure DNS Manager JSON v1 only. `validate` is read-only. `apply` requires the reviewed plan hash and either `If-None-Match` semantics for create or the exact preview ETag for replace. Deletions (`zones delete`, `records delete`) require exact-target confirmation: `rdns-admin` inspects the target and pins the ETag read before prompting (or accepts `--yes` and an optional `--if-match`), failing with 412 if the zone changed concurrently. BIND master files are not supported yet. Each API request fails after `--timeout` seconds (default 30, range 1 to 3600). `--help` on each command shows its options.

### MCP

The MCP server uses Python's standard library and communicates with the server through the REST API. Configure it in your MCP client, keeping the token in that client's local secret configuration:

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

MCP provides zone and record CRUD, import/export, cache flush, query diagnostics, and audit log/chain verification tools. Delete tools require a matching confirmation value and `if_match` ETag. See [`mcp/README.md`](mcp/README.md) for setup and [`docs/api.md`](docs/api.md) for request fields, validation, and response codes.

## Configuration modes

### Resolver with upstream forwarders

```toml
[server]
mode = "resolver"

[resolver]
forwarders = ["1.1.1.1:53", "8.8.8.8:53"]
```

Omit forwarders to use iterative resolution from root hints.

With DNSSEC validation enabled (the default), the forwarders must return DNSSEC records (RRSIG, DNSKEY, DS); otherwise every recursive answer fails validation with SERVFAIL. At startup `rdns` asks each forwarder (or, in iterative mode, two root servers) for the signed root DNSKEY RRset and logs an error and reports a health warning when the answer lacks it.

DNSSEC validation is partial. RFC 5011 trust-anchor refresh is opt-in and requires a pre-created state directory writable by the service account and not writable by group or other:

```toml
[resolver]
dnssec = true
dnssec_trust_anchor_state_file = "/var/lib/rdns/root-anchors.json"
```

The server fails closed if the configured state directory is missing or has unsafe permissions. It holds an exclusive OS file lock on the adjacent `root-anchors.json.lock` file for the lifetime of the store and refuses a second process opening the same state path. Keep the state and lock file on a filesystem whose advisory-lock semantics are reliable; processes that ignore the lock can still modify the file. After validating the persisted state at startup, the server removes only matching private temporary files owned by its effective user and syncs the directory; unrelated files and symlinks are left untouched. See [`docs/RFC_COMPLIANCE.md`](docs/RFC_COMPLIANCE.md) for current implementation limits and evidence.

### Authoritative zones from files

```toml
[server]
mode = "authoritative"

[authoritative]
source = "zone-files"
directory = "/etc/rdns/zones"
```

### PostgreSQL-backed authoritative service and API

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

`RDNS_DATABASE_URL` contains the PostgreSQL connection string. Keep credentials in the environment or a secret manager, not in the TOML file. The management API requires PostgreSQL-backed authoritative mode. Record changes advance the zone's SOA serial and PostgreSQL notifications trigger zone reloads.

## Operations and deployment

### Control socket

`rdns-control` communicates with the configured Unix socket. Examples:

```sh
rdns-control stats
rdns-control flush-cache
rdns-control flush-name example.com
```

### Metrics

When enabled, Prometheus metrics are exposed at `/metrics` on the configured metrics address. Restrict access to that endpoint according to your monitoring network policy.

### Deploy

- **Kubernetes / Helm:** hardened chart in [`deploy/helm/rdns/`](deploy/helm/rdns/) with `runAsNonRoot`, `readOnlyRootFilesystem`, `RuntimeDefault` seccomp, `capabilities.drop: [ALL]`, `PodDisruptionBudget`, and default-deny API/metrics `NetworkPolicy`.
- **Docker Compose:** see [PostgreSQL management stack](#postgresql-management-stack).
- **OCI container images:** multi-arch `linux/amd64` and `linux/arm64` images published to GHCR on tagged releases (`ghcr.io/fabriziosalmi/secure-dns-manager`), or build locally with `docker build -t secure-dns-manager .`.
- **Linux systemd:** hardened service unit in [`dist/rdns.service`](dist/rdns.service).
- **FreeBSD rc.d:** service script in [`dist/rdns.rc`](dist/rdns.rc).
- **macOS:** build from source with Cargo; review listener privileges and service supervision for your environment.

DNS listeners commonly use privileged ports. Configure capabilities, a service manager, or an appropriate deployment mechanism for your operating system; avoid running the service as root when privilege dropping or a narrower capability set is available.

## Architecture

```text
DNS clients ── UDP / TCP / optional TLS ── rdns (Secure DNS Manager)
                                           ├── RPZ policy
                                           ├── authoritative zone catalog
                                           └── recursive resolver and cache

Web UI ─┐
CLI ────┼── authenticated REST API (RBAC + audit chain + idempotency) ── PostgreSQL
MCP ────┘
```

Zones are loaded into the in-memory catalog for DNS serving. PostgreSQL is the source of truth in database mode; committed changes are observed through PostgreSQL notifications, with revision-based reconciliation every five seconds as a recovery path. That interval is a configured polling cadence, not a verified end-to-end propagation guarantee. The REST API owns database writes, so the UI, CLI, and MCP server do not connect to PostgreSQL directly.

## Lineage and acknowledgments

Secure DNS Manager originated from the MIT-licensed [rDNS](https://github.com/ZerosAndOnesLLC/rDNS) project and retains the `rdns`, `rdns-control`, and `rdns-admin` binary names for operational compatibility. It extends that Rust DNS engine with the enterprise security hardening, four-surface control plane, audit hash-chaining, idempotency, diagnostics, release attestation, Kubernetes packaging, and verification governance documented in this repository.

## License

This project is licensed under the [MIT License](LICENSE).
