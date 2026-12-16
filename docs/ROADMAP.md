# Engineering roadmap

This page tracks the release state and post-v2.0.0 conformance roadmap. Per-requirement status lives in
[`spec/requirements.toml`](https://github.com/fabriziosalmi/secure-dns-manager/blob/main/spec/requirements.toml) and is enforced by
`scripts/requirements_gate.py`. RFC-level detail lives in
[`RFC_COMPLIANCE.md`](RFC_COMPLIANCE.md).

## How completion is measured

A requirement is complete only in the `SPECS.md` §13.3 state **Verified**:
passing evidence tied to the exact candidate commit. The ledger enforces this:

```sh
python3 scripts/requirements_gate.py check    # ledger matches SPECS.md, named tests exist
python3 scripts/requirements_gate.py run      # runs named tests, writes target/requirements-evidence/<commit>/
python3 scripts/requirements_gate.py run --harness api      # also the API over HTTP against PostgreSQL (Docker)
python3 scripts/requirements_gate.py run --harness parity   # also the Docker parity suite
python3 scripts/requirements_gate.py status   # per-layer counts (table below)
```

## Baseline status (`v2.0.0`, increment `B3`)

All four release gates (`P0-A`, `P0-B`, `P0-C`, `P0-D`) are **closed** with `141 / 141` (`100.0%`) requirements verified, `0` unverified, `0` planned, and `0` waivers:

| Layer | Total | verified | implemented-unverified | planned | proposed | waived | rejected | unassessed | With evidence |
|---|---|---|---|---|---|---|---|---|---|
| Architecture | 8 | 8 | 0 | 0 | 0 | 0 | 0 | 0 | 8 |
| L1 Wire and records | 18 | 18 | 0 | 0 | 0 | 0 | 0 | 0 | 18 |
| L2 Authoritative | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| L3 Resolver and policy | 13 | 13 | 0 | 0 | 0 | 0 | 0 | 0 | 13 |
| L4 Management surfaces | 54 | 54 | 0 | 0 | 0 | 0 | 0 | 0 | 54 |
| Security | 14 | 14 | 0 | 0 | 0 | 0 | 0 | 0 | 14 |
| Operations | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Performance | 6 | 6 | 0 | 0 | 0 | 0 | 0 | 0 | 6 |
| Release and process | 11 | 11 | 0 | 0 | 0 | 0 | 0 | 0 | 11 |
| **All** | **141** | **141** | **0** | **0** | **0** | **0** | **0** | **0** | **141** |

| Gate | Scope | Ledger families | State |
|---|---|---|---|
| P0-A DNS protocol correctness | Authoritative, recursive, DNSSEC, EDNS, TCP/TLS, advertised record paths | SYS, ARCH, AUTH, REC, WIRE, RR | Closed (v2.0.0) |
| P0-B Supported-operation parity | Zone, record, DNSSEC, resolver, diagnostics, jobs, runtime settings across REST, CLI, MCP, and UI | MGMT, API, CLI, MCP, IO, UI, DIAG | Closed (v2.0.0) |
| P0-C Security and data integrity | Authentication, RBAC, secret redaction, bounded resources, atomic publication, concurrency, shutdown, migration, backup/restore | SEC, OPS | Closed (v2.0.0) |
| P0-D Release evidence and claims | Exact-source release gates, SLSA provenance, CycloneDX SBOM, VAL-001 walkthrough, reproducible performance | VER, VAL, CHG, PERF | Closed (v2.0.0) |

## Post-v2.0.0 DNS conformance roadmap

With the `v2.0.0` (`B3`) baseline complete, engineering focuses on closing the remaining optional and advanced DNS protocol conformance items, ordered by production priority:

### Wave 1: EDNS & Security Conformance Pack (Completed)
- **RFC 7873 / RFC 9018 Interoperable DNS Cookies**: stateless SipHash-2-4 server cookies verified against RFC 9018 Appendix A.1, constant-time validation, IPv4/IPv6 binding, secret rollover (`cookie_previous_secret`), optional UDP `BADCOOKIE (23)` enforcement, and TCP/DoT exemption.
- **RFC 8914 Extended DNS Errors**: full EDE emission across RPZ (`Blocked`, `ForgedAnswer`), ACL (`Prohibited`), authoritative refusal (`NotAuthoritative`), unsupported operations (`NotSupported`), serve-stale (`StaleAnswer`, `StaleNxdomainAnswer`), failure cache (`CachedError`), upstream failures (`NoReachableAuthority`, `NetworkError`), and DNSSEC rejections (`DnssecBogus`, `DnssecIndeterminate`, `UnsupportedNsec3Iterations`).
- **RFC 7828 `edns-tcp-keepalive`**: emitted on TCP and DoT only, never over UDP, with `FORMERR` on non-empty query options.
- **RFC 5001 NSID**: opt-in `[edns].nsid` support ignoring client query payloads per §2.2.

### Wave 2: Protocol Edge Cases, CI Interop Promotion & Fuzz Gate (Completed)
- **RFC 6672 DNAME §2.3 and §3.3**: refuse non-apex NS coexistence and wildcard DNAME owners across zone-file loading, API CRUD, and zone import.
- **RFC 8659 CAA §4.2 and §4.3**: enforce property-value syntax for `issue`, `issuewild`, and `iodef` while keeping extension tags forward-compatible.
- **CI conformance and fuzz gates**: promote offline BIND 9.20.30 and Unbound 1.26.2 suites (`dot-interop`, `dns64`, `rfc9460`, `rfc2782`, `rfc1035-wks`) into `interop-conformance`, and gate all three `fuzz/` targets in CI (`RUSTFLAGS="--cfg fuzzing" cargo check --manifest-path fuzz/Cargo.toml --locked`).

### Wave 3: Encrypted Transports Completeness (Completed)
- **RFC 7858 DNS-over-TLS Upstream**: encrypted forwarding (`[[resolver.dot_forwarders]]`) with strict PKIX CA and SNI/SAN hostname verification, ALPN `"dot"`, optional custom `ca_file`, hedged failover, and RFC 5452 response matching without silent plaintext fallback.
- **RFC 8484 DNS-over-HTTPS (DoH) Listener**: HTTPS listener (`[listeners.doh]`) serving `POST` (`application/dns-message`, 65,535-byte streaming cap) and `GET` (`?dns=<base64url-no-pad>`) on configurable `/dns-query`, RFC 8484 §5.1 `Cache-Control: max-age=<min_ttl>`, hot certificate reload, shared stream/per-source connection caps, rate limiting, recursion ACL, and `Transport::Doh` telemetry.

### Wave 4A: Zone Transfers, NOTIFY, and TSIG (Completed)
- **RFC 5936 AXFR & RFC 1995 IXFR**: opt-in `[authoritative.transfer]` (disabled fail-closed by default), multi-message TCP and DoT (XFR-over-TLS) streaming with opening/closing SOA framing, bounded per-zone IXFR delta journal with RFC 1982 serial arithmetic, automatic full-AXFR fallback, and UDP single-SOA hint.
- **RFC 1996 NOTIFY**: authenticated inbound NOTIFY across UDP/TCP/DoT and asynchronous outbound `also_notify` worker triggered on zone serial updates.
- **RFC 8945 TSIG**: `HMAC-SHA256`, `HMAC-SHA384`, and `HMAC-SHA512` with constant-time MAC validation, strict clock-fudge enforcement (`BADTIME` with 48-bit server time), `BADKEY`/`BADSIG` responses, `env:VAR` secret loading, and §5.3.1 chained multi-message response signing.

### Wave 4B: Online Authoritative DNSSEC Signing (Completed)
- **Online Authoritative DNSSEC Signing (RFC 4035 / RFC 5155 / RFC 6781 / RFC 9077 / RFC 9276)**: opt-in `[authoritative.dnssec]` supporting Ed25519 (Algorithm 15) and ECDSA P-256/SHA-256 (Algorithm 13), persistent owner-only (`0600`) KSK/ZSK key bundles, automatic NSEC / NSEC3 / NSEC3 Opt-Out chain synthesis with delegation-cut awareness, DS export (SHA-256 / SHA-384), pre-publish ZSK rollover, double-signature KSK rollover, transparent signing on catalog load/reload/PostgreSQL updates, and scheduled periodic signature refresh.

## Deployment profile parameters

`SPECS.md` §15 defines `TBD-001` through `TBD-009` as deployment-specific operator targets (maximum zone/RR capacity profile, RPO/RTO objectives, dedicated-runner SLOs, and multi-tenant authorization scope). These parameters are set per production deployment profile rather than hardcoded globally.
