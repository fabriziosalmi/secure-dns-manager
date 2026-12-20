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
python3 scripts/requirements_gate.py run --harness interop  # also the WIRE-001 BIND interop and in-flight limit tests (Docker)
python3 scripts/requirements_gate.py status   # per-layer counts (table below)
```

## Ledger status

The requirement ledger, `spec/requirements.toml`, records the state below. `python3 scripts/requirements_gate.py status` prints it, and `requirements_gate.py run` runs the tests and harness checks each entry names:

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
- **CI conformance and fuzz gates**: promote offline BIND 9.20.30 and Unbound 1.26.2 suites (`dot-interop`, `dns64`, `rfc9460`, `rfc2782`, `rfc1035-wks`) into `interop-conformance`, and compile all three `fuzz/` targets in CI (`RUSTFLAGS="--cfg fuzzing" cargo check --manifest-path fuzz/Cargo.toml --locked`); fuzzing runs are local.

### Wave 3: Encrypted Transports Completeness (Completed)
- **RFC 7858 DNS-over-TLS Upstream**: encrypted forwarding (`[[resolver.dot_forwarders]]`) with strict PKIX CA and SNI/SAN hostname verification, ALPN `"dot"`, optional custom `ca_file`, hedged failover, and RFC 5452 response matching without silent plaintext fallback.
- **RFC 8484 DNS-over-HTTPS (DoH) Listener**: HTTPS listener (`[listeners.doh]`) serving `POST` (`application/dns-message`, 65,535-byte streaming cap) and `GET` (`?dns=<base64url-no-pad>`) on configurable `/dns-query`, RFC 8484 §5.1 `Cache-Control: max-age=<min_ttl>`, hot certificate reload, shared stream/per-source connection caps, rate limiting, recursion ACL, and `Transport::Doh` telemetry.

### Wave 4A: Zone Transfers, NOTIFY, and TSIG (Completed)
- **RFC 5936 AXFR & RFC 1995 IXFR**: opt-in `[authoritative.transfer]` (disabled fail-closed by default), multi-message TCP and DoT (XFR-over-TLS) streaming with opening/closing SOA framing, bounded per-zone IXFR delta journal with RFC 1982 serial arithmetic, automatic full-AXFR fallback, and UDP single-SOA hint.
- **RFC 1996 NOTIFY**: authenticated inbound NOTIFY across UDP/TCP/DoT and asynchronous outbound `also_notify` worker triggered on zone serial updates.
- **RFC 8945 TSIG**: `HMAC-SHA256`, `HMAC-SHA384`, and `HMAC-SHA512` with constant-time MAC validation, strict clock-fudge enforcement (`BADTIME` with 48-bit server time), `BADKEY`/`BADSIG` responses, `env:VAR` secret loading, and §5.3.1 chained multi-message response signing.

### Wave 4B: Online Authoritative DNSSEC Signing (Completed)
- **Online Authoritative DNSSEC Signing (RFC 4035 / RFC 5155 / RFC 6781 / RFC 9077 / RFC 9276)**: opt-in `[authoritative.dnssec]` supporting Ed25519 (Algorithm 15) and ECDSA P-256/SHA-256 (Algorithm 13), persistent owner-only (`0600`) KSK/ZSK key bundles, automatic NSEC / NSEC3 / NSEC3 Opt-Out chain synthesis with delegation-cut awareness, DS export (SHA-256 / SHA-384), pre-publish ZSK rollover, double-signature KSK rollover, transparent signing on catalog load/reload/PostgreSQL updates, and scheduled periodic signature refresh.

### Wave 5A: Independent Interoperability & CI Gates for Waves 1–4B (Completed)
- **Wave 4B Online DNSSEC Signing Interop** (`tests/conformance/online-dnssec-signing-interop.sh`, CI `dnssec-conformance`): pinned BIND 9.20.30 `delv` (UDP/TCP) and Unbound 1.26.2 (`AD=1`) independently validate unsigned zones signed online by rDNS across Ed25519+NSEC, ECDSA P-256+NSEC3, and Ed25519+NSEC3 Opt-Out (positive answers, wildcards, NXDOMAIN, NODATA, ENT, unsigned delegations, `0600` key bundle permissions, and tampered-trust-anchor fail-closed break-tests).
- **Wave 4A AXFR / IXFR / NOTIFY / TSIG Interop** (`tests/conformance/zone-transfer-tsig-bind-interop.sh`, CI `interop-conformance`): pinned BIND 9.20.30 `named` secondary and `dig -y` independently verify multi-message TSIG AXFR (`HMAC-SHA256`/`384`/`512`), RFC 8945 §5.2 TSIG-signed SOA refresh queries, live `SIGHUP` reload + outbound TSIG `NOTIFY` triggering secondary `IXFR` sync, explicit `dig IXFR` delta verification, inbound `NOTIFY`, and fail-closed `BADKEY`/`BADSIG`/`REFUSED` rejections.
- **Wave 3 DoH Listener + DoT Upstream Interop** (`tests/conformance/doh-and-dot-upstream-interop.sh`, CI `interop-conformance`): end-to-end RFC 8484 DoH (HTTP/1.1 over TLS, ALPN `http/1.1`, `POST`/`GET`, keep-alive, `Cache-Control: max-age`, HTTP `400/404/405/413/415`) forwarding exclusively over RFC 7858 DoT to pinned Unbound 1.26.2 (no plaintext port 53), plus wrong-SNI PKIX fail-closed `SERVFAIL` break-test.
- **Wave 1 EDNS & Security Pack Interop** (`tests/conformance/edns-wave1-bind-interop.sh`, CI `interop-conformance`): pinned BIND 9.20.30 `dig` independently verifies RFC 7873/9018 UDP `BADCOOKIE` + automatic retry `(good)` + TCP exemption, RFC 5001 NSID opt-in emission, RFC 7828 `edns-tcp-keepalive` (TCP-only, never UDP), and RFC 8914 EDE codes (`15` Blocked, `18` Prohibited, `20` Not Authoritative, `21` Not Supported).

### Wave 5B: Four-Surface Operational Parity for DNSSEC Signing & Transfers (Completed)
- **REST API & OpenAPI 3.1** (`src/api/dnssec_transfers.rs`, `spec/openapi/api-v1.openapi.json`): `GET /api/v1/zones/{zone}/dnssec`, `POST /api/v1/zones/{zone}/dnssec/actions` (`resign`, `prepublish_zsk`, `activate_zsk`, `start_ksk_rollover`, `finish_ksk_rollover`, `purge_retired`), `GET /api/v1/zones/{zone}/transfers`, and `POST /api/v1/zones/{zone}/transfers/notify` with admin RBAC, PostgreSQL audit logging, and strict `SEC-011` redaction (never exposing private keys or TSIG secrets).
- **CLI, MCP, and Web UI parity**: exposed in `rdns-admin zones dnssec|dnssec-action|transfers|notify`, MCP (`dns_get_zone_dnssec`, `dns_run_zone_dnssec_action`, `dns_get_zone_transfers`, `dns_trigger_zone_notify`), and the `ZoneDetail` UI (`ZoneDnssecTransfersPanel`, IT/EN i18n, automated axe-core checks), gated by `tests/openapi/check_api_v1.py` and `tests/openapi/check_surface_parity.py`.

### Wave 6A: Secondary/Slave Authoritative Zones (Completed)
- **Inbound AXFR/IXFR, SOA Timers, and NOTIFY Wakeup** (`src/auth/secondary.rs`, `[[authoritative.secondary_zones]]`): pulls zones from configured primaries using RFC 5936 AXFR (cold start) and RFC 1995 IXFR (with automatic AXFR fallback), enforces RFC 8945 TSIG (including §5.3.1 chained multi-message verification), tracks RFC 1035 SOA `refresh`/`retry`/`expire` eviction, and wakes immediately on authenticated RFC 1996 inbound `NOTIFY`.
- **Independent BIND 9.20.30 Primary Interop Gate** (`tests/conformance/secondary-zone-bind-interop.sh`, CI `interop-conformance`): verifies cold-start AXFR, `rndc reload` -> TSIG `NOTIFY` -> live sync, record addition/deletion, and wrong-TSIG fail-closed rejection against pinned BIND 9.20.30 primary.

### Wave 6B: RFC 2136 Dynamic DNS Updates (DDNS) (Completed)
- **TSIG-Authenticated RFC 2136 UPDATE** (`src/auth/ddns.rs`, `allow_update` per-zone ACL): supports atomic prerequisite evaluation (`YXDOMAIN`, `NXDOMAIN`, `YXRRSET`, `NXRRSET`), add / delete RR / delete RRset / delete all (preserving apex `SOA`/`NS`), `NOTZONE` enforcement, automatic SOA serial increment, and publication through `ZoneCatalog` (triggering online DNSSEC re-signing, IXFR delta journaling, and outbound `NOTIFY`). Since wave 1 of the RFC audit (2026-12-20) an update is stored in PostgreSQL before it is answered, `allow_update` requires `source = "database"`, and CNAME and DNAME conflicts are ignored as RFC 2136 §3.4.2.2 and RFC 6672 §5.2 require.
- **Independent BIND 9.20.30 `nsupdate` Interop Gate** (`tests/conformance/rfc2136-nsupdate-bind-interop.sh`, CI `interop-conformance`): verifies UDP and TCP (`-v`) TSIG `nsupdate` add/replace/delete, prerequisite enforcement (`YXDOMAIN`), serial auto-increment, fail-closed rejection of unsigned and wrong-TSIG updates, and an update that survives a restart of rdns with `source = "database"`.

### Wave 6C: HTTP/2 DoH (`h2`) & RFC 7344/8078 `CDS`/`CDNSKEY` Publication (Completed)
- **RFC 8484 HTTP/2 (`h2`) + HTTP/1.1 Auto-Negotiation** (`src/listener/doh.rs`, `src/server.rs`): advertises TLS ALPN `["h2", "http/1.1"]` and serves both HTTP/2 (bounded to 64 concurrent streams per connection) and HTTP/1.1 via `hyper-util` auto builder. Independently verified with pinned BIND 9.20.30 `dig +https=/dns-query` (HTTP/2 POST) and `dig +https-get=/dns-query` (HTTP/2 GET) for both authoritative and end-to-end DoH -> DoT -> Unbound 1.26.2 queries in `tests/conformance/doh-and-dot-upstream-interop.sh` (CI `interop-conformance`).
- **RFC 7344 / RFC 8078 `CDS` & `CDNSKEY` Online Publication** (`src/auth/signer.rs`, `[authoritative.dnssec].publish_cds`): synthesizes apex `CDNSKEY` (TYPE 60) and SHA-256/SHA-384 `CDS` (TYPE 59) records for active KSKs, includes them in NSEC/NSEC3 bitmaps, and signs both RRsets with the active KSK(s) per RFC 7344 §4.1 (configurable via `publish_cds`, enabled by default). Independently validated by pinned BIND 9.20.30 `delv` (UDP/TCP) and Unbound 1.26.2 (`AD=1`) across Ed25519+NSEC, ECDSA P-256+NSEC3, and Ed25519+NSEC3 Opt-Out in `tests/conformance/online-dnssec-signing-interop.sh` (CI `dnssec-conformance`).

### Wave 7A: RFC 9250 DNS-over-QUIC (DoQ) Listener (Completed)
- **RFC 9250 DoQ Listener** (`src/listener/doq.rs`, `[listeners.doq]`): serves DNS wire messages over QUIC / TLS 1.3 (ALPN `"doq"`) using one client-initiated bidirectional stream per query with 2-octet big-endian length prefixing, unidirectional streams disabled, 0-RTT early data disabled (`max_early_data_size = 0`), RFC 9250 §4.3 error codes (`DOQ_NO_ERROR`, `DOQ_INTERNAL_ERROR`, `DOQ_PROTOCOL_ERROR`, `DOQ_REQUEST_CANCELLED`, `DOQ_EXCESSIVE_LOAD`), RFC 9250 §5.5.2 suppression of `edns-tcp-keepalive`, shared stream/per-source/listener connection caps, rate limiting, recursion ACL, lock-free `SIGHUP` hot certificate reload via `quinn::Endpoint::set_server_config`, and `Transport::Doq` telemetry.
- **Independent Knot DNS 3.6.3 Interop CI Gate** (`tests/conformance/doq-knot-interop.sh`, CI `interop-conformance`): pinned CZ.NIC Knot DNS 3.6.3 `kdig +quic` independently verifies authoritative `A`/`TXT`/`NXDOMAIN`, end-to-end DoQ -> DoT -> Unbound 1.26.2, wrong-hostname PKIX fail-closed rejection, and live `SIGHUP` TLS certificate rotation without restarting rDNS.

### Wave 7B: RFC 7871 EDNS Client Subnet (ECS) Policy (Completed)
- **RFC 7871 ECS Codec & Privacy-First Policy** (`src/protocol/edns.rs`, `[edns].ecs_enabled` / `ecs_ipv4_prefix_len` / `ecs_ipv6_prefix_len`): opt-in (disabled by default for client privacy). Strictly validates RFC 7871 §6 wire framing (family IPv4/IPv6, `SCOPE PREFIX-LENGTH = 0` in queries, prefix bounds, exact address length, and §7.2.2 duplicate-ECS rejection with `FORMERR`), zeroes trailing host bits, provides privacy prefix clamping (`/24` IPv4, `/56` IPv6, preserving `0/0` privacy opt-out), echoes global-scope (`SCOPE = 0`) ECS replies per §7.3.1 across UDP/TCP/DoT/DoH/DoQ, and surfaces `features.edns_client_subnet` in `GET /api/v1/capabilities`.
- **Independent BIND 9.20.30 `dig +subnet` CI Gate** (`tests/conformance/edns-wave1-bind-interop.sh`, CI `interop-conformance`): verifies IPv4 `/24`, IPv6 `/56` host-bit masking, `0.0.0.0/0` privacy opt-out, omission when disabled, and `FORMERR` break-test on non-zero query scope.

### Wave 7C: Four-Surface Operational Parity for Secondary Zones & DDNS (Completed)
- **REST API & OpenAPI 3.1** (`src/api/dnssec_transfers.rs`, `spec/openapi/api-v1.openapi.json`, `34` operations): enriched `GET /api/v1/zones/{zone}/transfers` with `allow_update` (RFC 2136 DDNS CIDR ACL) and `ddns_enabled`, and added `GET /api/v1/secondary-zones` and `POST /api/v1/secondary-zones/{zone}/refresh` (admin RBAC + atomic PostgreSQL audit event + immediate AXFR/IXFR pull wakeup; TSIG key names only, never secrets).
- **CLI, MCP, and Web UI parity**: exposed in `rdns-admin zones secondary-list|secondary-refresh`, MCP (`dns_list_secondary_zones`, `dns_refresh_secondary_zone`, `33` tools), and `ZoneDnssecTransfersPanel` (DDNS ACL badge/CIDRs + secondary zone primaries and refresh button, IT/EN i18n), gated by `tests/openapi/check_api_v1.py` and `tests/openapi/check_surface_parity.py`.

### Wave 8A: RFC 8484 DoH & RFC 9250 DoQ Upstream Forwarding (Completed)
- **DoH Upstream** (`src/resolver/doh_upstream.rs`, `[[resolver.doh_forwarders]]`): HTTP/2 + HTTP/1.1 POST `application/dns-message` via `reqwest` (`http2` feature enabled), Message ID `0`, pinned `resolve()` IP:port, `redirect::Policy::none()`, `no_proxy()`, 5s connect timeout, 65,535-byte response cap, strict PKIX CA + SNI/SAN verification, connection pooling, and hedged failover.
- **DoQ Upstream** (`src/resolver/doq_upstream.rs`, `[[resolver.doq_forwarders]]`): QUIC / TLS 1.3 via `quinn`, ALPN `"doq"`, 0-RTT disabled, Message ID `0` per RFC 9250 §4.2.1, 2-octet big-endian framing, multiplexed connection pooling with stale-connection eviction and single reconnect, strict PKIX CA + SNI/SAN verification, and hedged failover.
- **CI Interop Gate** (`tests/conformance/doh-doq-upstream-interop.sh`, CI `interop-conformance`): offline Docker suite verifying `rDNS -> BIND 9.20.30` DoH and `rDNS -> rDNS` DoQ including wrong-SNI `SERVFAIL` break-tests.

### Wave 8B: Multi-cert TLS SNI Selection on DoT, DoH, and DoQ (Completed)
- **Per-host SNI Certificates** (`src/config.rs`, `src/listener/tls.rs`, `src/listener/doq.rs`, `src/server.rs`): added `TlsSniCertConfig` and optional `sni_certs` on `[listeners.tls]`, `[listeners.doh]`, and `[listeners.doq]` with lowercase/trailing-dot normalization, RFC 6125 exact and single-label wildcard (`*.example.com`) matching, `MultiCertSniResolver`, leaf `notBefore`/`notAfter` checks across all loaded certs, earliest-expiry metric tracking, and atomic fail-closed hot reloads.

### Wave 8C: Reproducible Linux Benchmark Verification (Completed)
- **Regression check on a GitHub-hosted runner** (`benchmark.yml` run `50392298904` on `fb9a4c7`, `ubuntu-24.04`): `PASS PERF-005` against `ubuntu-24.04-v1.18.0.json` (`3000.0 QPS`, `0` lost packets, avg `0.038-0.068 ms`).

### Wave 9A: Encrypted Per-Domain Forward Zones (Completed)
- **Per-Domain Encrypted `[[resolver.forward_zones]]`** (`src/config.rs`, `src/resolver/recursive.rs`, PR #83): supports `dot_forwarders`, `doh_forwarders`, and `doq_forwarders` with fail-closed single-transport validation and unified forwarding across both normal resolution and DNSSEC material fetches.

### Wave 9B: Linux Landlock Runtime Confinement (Completed)
- **Zero-Dependency Landlock ABI v1+ Sandbox** (`src/security/sandbox.rs`, `src/server.rs`, PR #84): enforces exec/write confinement on Linux alongside `NO_NEW_PRIVS` and non-dumpable process hardening.

### Wave 9C: CertMate Integration Guide (Completed)
- **Operator Integration Guide** (`docs/certmate-integration.md`, `docs/.vitepress/config.mts`, PR #84): documents deploying certificates issued by CertMate to the DoT, DoH and DoQ listeners, with per-name certificate selection and reload without restart.

## Deployment profile parameters

`SPECS.md` §15 defines `TBD-001` through `TBD-009` as deployment-specific operator targets (maximum zone/RR capacity profile, RPO/RTO objectives, dedicated-runner SLOs, and multi-tenant authorization scope). These parameters are set per production deployment profile rather than hardcoded globally.
