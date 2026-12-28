<div align="center">
  <img src="docs/public/logo.svg" alt="Secure DNS Manager logo" width="56" height="56" />
  <h1>Secure DNS Manager</h1>
  <p><strong>Authoritative and recursive DNS server in Rust, managed through one REST API</strong></p>
  <p>Zones in files or PostgreSQL. REST API, CLI, MCP adapter and web UI. Hash-chained audit log. Releases with SLSA build provenance. MIT licensed.</p>

  <p>
    <a href="https://github.com/fabriziosalmi/secure-dns-manager/releases"><img src="https://img.shields.io/github/v/release/fabriziosalmi/secure-dns-manager?style=flat-square&color=2563eb&label=release" alt="Latest release" /></a>
    <a href="https://github.com/fabriziosalmi/secure-dns-manager/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/fabriziosalmi/secure-dns-manager/ci.yml?branch=main&style=flat-square&label=CI" alt="CI status" /></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-16a34a?style=flat-square" alt="MIT License" /></a>
  </p>

  <p>
    <a href="https://fabriziosalmi.github.io/secure-dns-manager/">Documentation</a> &middot;
    <a href="https://fabriziosalmi.github.io/secure-dns-manager/it/">Italiano</a> &middot;
    <a href="#quick-start">Quick start</a> &middot;
    <a href="#limits">Limits</a> &middot;
    <a href="SECURITY.md">Security policy</a>
  </p>
</div>

---

## What it is

`rdns` serves zones from RFC 1035 files or PostgreSQL and resolves iteratively or through forwarders over UDP, TCP, DoT, DoH and DoQ, with DNSSEC validation and opt-in online signing. The `rdns-admin` CLI, the MCP adapter and the React web UI all use the same authenticated REST API, and every committed change writes a row to a SHA-256 hash-chained audit log in the same PostgreSQL transaction.

The documentation site is the reference: [fabriziosalmi.github.io/secure-dns-manager](https://fabriziosalmi.github.io/secure-dns-manager/) ([Italiano](https://fabriziosalmi.github.io/secure-dns-manager/it/)).

## Quick start

Docker Compose runs PostgreSQL, `rdns` and the web UI. Create `.env` with four separate random secrets and never commit it. The stack runs `deploy/db-init.sql` and `rdns --migrate-only` as one-shot services before the server, which connects as the least-privilege role `rdns_app` (see [database roles](docs/operations.md#database-roles-and-migrations)).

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

Open [http://127.0.0.1:8081](http://127.0.0.1:8081) and sign in with `RDNS_API_TOKEN`.

The Compose file binds DNS to `127.0.0.1:53` and the UI to `127.0.0.1:8081`, and does not publish the API port. Docker forwards host traffic through the Compose gateway address, which [`deploy/rdns.toml`](deploy/rdns.toml) allows to recurse. Publishing port 53 on other interfaces without narrowing that ACL, or without `server.mode = "authoritative"`, makes an open resolver.

For local or bare-metal setup, `rdns init` generates a starter configuration (with `--profile homelab|resolver|authoritative|enterprise` or `--interactive`) and `rdns doctor` validates the configuration and environment. Ready-to-use manifests for Portainer, CasaOS, Coolify and cloud-init live under `deploy/`. Helm, release archives, systemd, FreeBSD and source builds are in the [installation guide](https://fabriziosalmi.github.io/secure-dns-manager/install).

## Limits

- Transfers, NOTIFY and RFC 2136 updates answer `NOTIMP` until `[authoritative.transfer]` is enabled.
- Online DNSSEC signing is opt-in per zone, with Ed25519 (algorithm 15), ECDSA P-256 (algorithm 13) or RSA/SHA-256 (algorithm 8). There is no HSM or PKCS#11 support.
- Automatic rollover of DNSSEC trust anchors (RFC 5011) is off until `dnssec_trust_anchor_state_file` is set. See [RFC conformance](https://fabriziosalmi.github.io/secure-dns-manager/RFC_COMPLIANCE).
- Class IN only. RPZ enforces `qname`, `client-ip`, `ip`, `nsdname` and `nsip` triggers. Global encrypted forwarders fail over across configured transports (`DoQ -> DoH -> DoT`) without falling back to plain DNS.
- Two roles, `admin` and `readonly`, with optional per-zone token scope. Import accepts the JSON export format and BIND zone files with `$GENERATE` (up to 65,536 records per directive) and without `$INCLUDE`.
- Linux confinement is Landlock (kernel 5.13 and later) plus a `seccomp-bpf` denylist on x86_64/aarch64; FreeBSD uses Capsicum; macOS has no sandbox.

## Documentation

| Topic | Page |
| --- | --- |
| Install and configure | [Installation](https://fabriziosalmi.github.io/secure-dns-manager/install) · [Configuration examples](https://fabriziosalmi.github.io/secure-dns-manager/use-cases) · [Features and limits](https://fabriziosalmi.github.io/secure-dns-manager/features) |
| Operate | [Operations](https://fabriziosalmi.github.io/secure-dns-manager/operations) · [Backup and restore](https://fabriziosalmi.github.io/secure-dns-manager/backup-restore) · [TLS certificates](https://fabriziosalmi.github.io/secure-dns-manager/certmate-integration) |
| Reference | [Management API](https://fabriziosalmi.github.io/secure-dns-manager/api) · [Record types](https://fabriziosalmi.github.io/secure-dns-manager/RECORD_TYPE_SUPPORT) · [RFC conformance](https://fabriziosalmi.github.io/secure-dns-manager/RFC_COMPLIANCE) · [OpenAPI contract](spec/openapi/api-v1.openapi.json) · [MCP adapter](mcp/README.md) |
| Project | [Benchmarks](https://fabriziosalmi.github.io/secure-dns-manager/benchmarks) · [Changelog](CHANGELOG.md) · [Security policy](SECURITY.md) · [Specifications](SPECS.md) and [requirement ledger](spec/requirements.toml) |
| Evidence records | [Release evidence](spec/evidence/RELEASE_EVIDENCE.md) · [DNSSEC requirement reconciliation](spec/evidence/DNSSEC_REQUIREMENT_RECONCILIATION.md) · [VAL-001 walkthrough](spec/evidence/val-001-walkthrough.md) · [Conformance waves](spec/evidence/conformance-waves.md) |

## Lineage and license

Secure DNS Manager is derived from the MIT-licensed [rDNS](https://github.com/ZerosAndOnesLLC/rDNS) project and keeps its binary names, `rdns`, `rdns-control` and `rdns-admin`, for operational compatibility.

Licensed under the [MIT License](LICENSE).
