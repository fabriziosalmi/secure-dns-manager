---
layout: home

hero:
  name: Secure DNS Manager
  text: Authoritative and recursive DNS in Rust
  tagline: Single-binary DNS server with PostgreSQL-backed zones, REST API, CLI, MCP server, and React management UI. MIT licensed.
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
  - title: Authoritative & Recursive Engine
    details: Serve RFC 1035 zone files or PostgreSQL-backed zones with hot LISTEN/NOTIFY reloads, iterative QNAME-minimized resolution, forwarders, DNS64, and RPZ filtering.
  - title: Four-Surface Management Parity
    details: Versioned OpenAPI 3.1 REST API, rdns-admin CLI, stdio MCP server, and WCAG 2.2 AA React UI sharing identical strong-ETag optimistic concurrency and append-only audit logging.
  - title: Hardened by Default
    details: Multi-token RBAC (admin/readonly), sharded RRL with slip ratio and IPv6 /56 aggregation, non-root read-only containers with cap_drop ALL, and pinned SHA-256 container digests.
  - title: Observability & Reproducible Benchmarks
    details: Bounded-cardinality Prometheus /metrics, opt-in redacted query logging, live PostgreSQL-reconciled runtime stats, and a reproducible Docker/dnsperf benchmark harness.
---
