---
layout: home

hero:
  name: Secure DNS Manager
  text: Enterprise authoritative and recursive DNS in Rust
  tagline: Built on the rDNS engine with a PostgreSQL control plane, four-surface management (REST, CLI, MCP, React UI), SHA-256 hash-chained audit logging, and SLSA-attested releases. MIT licensed.
  actions:
    - theme: brand
      text: Install
      link: /install
    - theme: alt
      text: Management API
      link: /api
    - theme: alt
      text: GitHub
      link: https://github.com/fabriziosalmi/secure-dns-manager

features:
  - title: Authoritative & Recursive Engine (rDNS Core)
    details: Serve RFC 1035 zone files or PostgreSQL-backed zones with hot LISTEN/NOTIFY reloads, authenticated TTL-bounded RFC 8109 root priming, QNAME-minimized iterative resolution, forwarders, DNS64, and fail-closed RPZ filtering.
  - title: Four-Surface Management Parity
    details: Versioned OpenAPI 3.1 REST API, rdns-admin CLI, stdio MCP server, and WCAG 2.2 AA React UI sharing strong-ETag concurrency, admin-only Idempotency-Key retries, cache flush, and local-engine query diagnostics.
  - title: Hardened & Auditable by Default
    details: Constant-time multi-token RBAC (admin/readonly), append-only SHA-256 hash-chained PostgreSQL audit trail with live verification, sharded RRL with slip ratio, IPv6 /64 TCP/DoT stream caps, and non-root containers.
  - title: Enterprise Supply Chain & Benchmarks
    details: SHA-pinned release pipeline producing native Linux x86_64/aarch64 binaries, multi-arch GHCR OCI images, CycloneDX SBOMs, SLSA build provenance, Helm chart packaging, and reproducible Linux dnsperf benchmarks.
---
