<script setup lang="ts">
import { withBase } from 'vitepress'
</script>

<template>
  <div class="sdm-page">
    <section class="sdm-hero">
      <div class="sdm-container">
        <div class="sdm-hero-inner">
          <a
            class="sdm-eyebrow"
            href="https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v2.7.3"
          >
            <span class="sdm-eyebrow-dot" aria-hidden="true"></span>
            <span>v2.7.3 · Rust · MIT license</span>
          </a>
          <h1 class="sdm-hero-title">
            Authoritative &amp; Recursive DNS,
            <span class="sdm-hero-accent">Engineered for Production.</span>
          </h1>
          <p class="sdm-hero-lead">
            Secure DNS Manager serves zones from RFC 1035 files or PostgreSQL and resolves iteratively or through
            forwarders over UDP, TCP, DoT, DoH and DoQ. The web UI, the <code>rdns-admin</code> CLI
            and the MCP adapter all use the same REST API, and every committed change writes a
            hash-chained audit row in the same transaction.
          </p>
          <div class="sdm-hero-actions">
            <a class="sdm-btn sdm-btn-primary" :href="withBase('/install')">Quick Start</a>
            <a class="sdm-btn sdm-btn-secondary" :href="withBase('/api')">Management API (v1)</a>
            <a
              class="sdm-btn sdm-btn-ghost"
              href="https://github.com/fabriziosalmi/secure-dns-manager"
            >
              View on GitHub
            </a>
          </div>
        </div>

        <div class="sdm-stats-grid" aria-label="Scope">
          <div class="sdm-stat">
            <div class="sdm-stat-value">DoT/DoH/DoQ</div>
            <div class="sdm-stat-label">Plus UDP and TCP, as listeners and forwarders</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">43 types</div>
            <div class="sdm-stat-label">Record types managed in the UI, API, CLI and MCP</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">DNSSEC</div>
            <div class="sdm-stat-label">Validation; opt-in online signing</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">OCI · Helm</div>
            <div class="sdm-stat-label">Multi-arch images, Kubernetes chart, Linux archives</div>
          </div>
        </div>
      </div>
    </section>

    <section class="sdm-section">
      <div class="sdm-container">
        <div class="sdm-release-card">
          <div class="sdm-release-top">
            <div class="sdm-release-heading">
              <span class="sdm-badge">v2.7.3</span>
              <span class="sdm-release-title">New in 2.7.3</span>
            </div>
            <a
              class="sdm-release-link"
              href="https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v2.7.3"
            >
              Release notes and artifacts
            </a>
          </div>
          <ul class="sdm-release-list">
            <li>
              DNSSEC key bundles can be encrypted at rest with AES-256-GCM
              (<code>RDNS_DNSSEC_KEY_ENCRYPTION_KEY</code>).
            </li>
            <li>API tokens accept an expiry time, a revoked flag and a list of zones they may access.</li>
            <li>A ThreadSanitizer workflow runs selected concurrent tests every week.</li>
          </ul>
        </div>
      </div>
    </section>

    <section class="sdm-section sdm-section-alt">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Core Capabilities</span>
          <h2 class="sdm-section-title">What it does</h2>
        </div>

        <div class="sdm-card-grid">
          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <circle cx="12" cy="12" r="9" />
                <path d="M3.6 9h16.8M3.6 15h16.8M12 3a14.5 14.5 0 0 0 0 18M12 3a14.5 14.5 0 0 1 0 18" />
              </svg>
            </div>
            <h3 class="sdm-card-title">Authoritative &amp; Recursive Core</h3>
            <p class="sdm-card-body">
              Serve RFC 1035 zone files or PostgreSQL zones with hot
              <code>LISTEN/NOTIFY</code> reloads, authenticated RFC 8109 root priming, RFC 9156
              QNAME minimization, a 256-shard serve-stale cache, and DoT, DoH and DoQ on
              <code>rustls</code>. Opt-in zone transfers, NOTIFY, TSIG, dynamic updates and online
              DNSSEC signing.
            </p>
          </article>

          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <rect x="3" y="4" width="18" height="6" rx="2" />
                <rect x="3" y="14" width="18" height="6" rx="2" />
                <path d="M7 7h.01M7 17h.01" />
              </svg>
            </div>
            <h3 class="sdm-card-title">One API, four clients</h3>
            <p class="sdm-card-body">
              Versioned OpenAPI 3.1 REST API, <code>rdns-admin</code> CLI, stdio MCP server, and
              React UI share strong <code>ETag</code> concurrency, admin-only
              <code>Idempotency-Key</code> retries, cache flush, and local query diagnostics.
            </p>
          </article>

          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <path d="M12 3l7 3v6c0 4.5-3 7.8-7 9-4-1.2-7-4.5-7-9V6l7-3z" />
                <path d="M9.5 12.2l1.8 1.8 3.5-3.8" />
              </svg>
            </div>
            <h3 class="sdm-card-title">Tamper-Evident Audit &amp; RBAC</h3>
            <p class="sdm-card-body">
              Constant-time multi-token RBAC (<code>admin</code> and <code>readonly</code> roles),
              fail-closed 32-byte token validation, and an append-only SHA-256 hash-chained
              PostgreSQL audit trail with live verification via <code>/api/v1/audit/verify</code>.
            </p>
          </article>

          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z" />
                <path d="M12 8v4M12 16h.01" />
              </svg>
            </div>
            <h3 class="sdm-card-title">Fail-Closed RPZ &amp; Rate Limiting</h3>
            <p class="sdm-card-body">
              RPZ exact and wildcard policy zones with startup fail-closed validation, configurable
              precedence and per-zone overrides, sharded RRL with slip ratio, IPv6
              <code>/64</code> TCP/DoT stream caps, and OS privilege dropping.
            </p>
          </article>

          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <path d="M21 16V8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16z" />
                <path d="M3.3 7l8.7 5 8.7-5M12 22V12" />
              </svg>
            </div>
            <h3 class="sdm-card-title">Releases</h3>
            <p class="sdm-card-body">
              SHA-pinned GitHub Actions publishing native Linux <code>x86_64</code>/<code
                >aarch64</code
              >
              tarballs, multi-arch GHCR OCI images, CycloneDX SBOMs, SLSA build provenance, and a
              hardened Kubernetes Helm chart.
            </p>
          </article>

          <article class="sdm-card">
            <div class="sdm-card-icon" aria-hidden="true">
              <svg
                width="20"
                height="20"
                viewBox="0 0 24 24"
                fill="none"
                stroke="currentColor"
                stroke-width="1.8"
                stroke-linecap="round"
                stroke-linejoin="round"
                aria-hidden="true"
                focusable="false"
              >
                <path d="M3 3v18h18" />
                <path d="M7 15l4-4 3 3 6-7" />
              </svg>
            </div>
            <h3 class="sdm-card-title">Reproducible Linux Benchmarks</h3>
            <p class="sdm-card-body">
              Isolated RFC 2544 Docker <code>dnsperf</code> harness with binary provenance,
              <code>VmHWM</code> memory sampling, interleaved Unbound control runs, and regression
              checks against a baseline from the same runner OS and architecture.
            </p>
          </article>
        </div>
      </div>
    </section>

    <section class="sdm-section">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Architecture</span>
          <h2 class="sdm-section-title">One API for every client, checked module boundaries</h2>
          <p class="sdm-section-sub">
            The listener, resolver, cache and protocol code cannot import the database driver, so
            queries are answered from memory. The CLI, the MCP adapter and the UI use only the REST
            API. CI checks these ten boundaries with
            <code>check_architecture_boundaries.py</code>.
          </p>
        </div>

        <div class="sdm-arch-stack">
          <div class="sdm-surface-grid">
            <div class="sdm-surface-card">
              <div class="sdm-surface-tag">SURFACE 01 · HTTP</div>
              <div class="sdm-surface-name">OpenAPI 3.1 REST API</div>
              <div class="sdm-surface-desc">
                Versioned <code>/api/v1</code> endpoints, live spec, strong ETag, Idempotency-Key,
                RBAC.
              </div>
            </div>
            <div class="sdm-surface-card">
              <div class="sdm-surface-tag">SURFACE 02 · CLI</div>
              <div class="sdm-surface-name">rdns-admin CLI</div>
              <div class="sdm-surface-desc">
                Scriptable JSON automation for zones, records, imports, diagnostics, and audit
                checks.
              </div>
            </div>
            <div class="sdm-surface-card">
              <div class="sdm-surface-tag">SURFACE 03 · AGENTS</div>
              <div class="sdm-surface-name">stdio MCP Server</div>
              <div class="sdm-surface-desc">
                MCP protocol 2024-11-05 to 2025-11-25, strict schemas, no automatic write retry, typed outputs.
              </div>
            </div>
            <div class="sdm-surface-card">
              <div class="sdm-surface-tag">SURFACE 04 · WEB</div>
              <div class="sdm-surface-name">React Web Console</div>
              <div class="sdm-surface-desc">
                Automated axe-core accessibility checks, English/Italian UI, 43 record editors, cache &amp; diagnostics
                panels.
              </div>
            </div>
          </div>

          <div class="sdm-arch-layer">
            <div class="sdm-arch-layer-title">
              PostgreSQL Control Plane &amp; Append-Only Audit Ledger
            </div>
            <div class="sdm-arch-layer-meta">
              LISTEN/NOTIFY hot reload · SHA-256 hash chain · revision reconciliation ·
              backup/restore scripts
            </div>
          </div>

          <div class="sdm-arch-layer sdm-arch-layer-core">
            <div class="sdm-arch-layer-title">DNS engine (UDP, TCP, DoT, DoH, DoQ)</div>
            <div class="sdm-arch-layer-meta">
              Zero DB calls on query path · TCP_NODELAY single-write · 256-shard cache · RRL · RPZ ·
              DNSSEC
            </div>
          </div>
        </div>
      </div>
    </section>

    <section class="sdm-section sdm-section-alt">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Measured Performance</span>
          <h2 class="sdm-section-title">Fixed-load baseline, version 1.18.0 (18/18 lossless)</h2>
          <p class="sdm-section-sub">
            Measured on GitHub-hosted Linux <code>ubuntu-24.04</code> (<code>2 vCPU</code>,
            <code>1 GiB RAM</code> per container, isolated RFC 2544 Docker network, 3 x 10s
            repetitions, 32 clients, 2 sender threads, 3,000 QPS offered cap, 0% loss, 100%
            <code>NOERROR</code>).
          </p>
        </div>

        <div class="sdm-table-wrap">
          <table class="sdm-bench-table">
            <thead>
              <tr>
                <th>Profile / Target</th>
                <th class="sdm-num">Median QPS</th>
                <th class="sdm-num">p50 (ms)</th>
                <th class="sdm-num">p95 (ms)</th>
                <th class="sdm-num">p99 (ms)</th>
                <th class="sdm-num">Lossless</th>
              </tr>
            </thead>
            <tbody>
              <tr>
                <td><code>authoritative-udp</code> (rdns)</td>
                <td class="sdm-num">2,999.99</td>
                <td class="sdm-num">0.044</td>
                <td class="sdm-num">0.067</td>
                <td class="sdm-num">0.087</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
              <tr>
                <td><code>authoritative-tcp</code> (rdns)</td>
                <td class="sdm-num">3,000.00</td>
                <td class="sdm-num">0.043</td>
                <td class="sdm-num">0.069</td>
                <td class="sdm-num">0.077</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
              <tr>
                <td><code>recursive-cache-hit</code> (rdns)</td>
                <td class="sdm-num">3,000.00</td>
                <td class="sdm-num">0.038</td>
                <td class="sdm-num">0.058</td>
                <td class="sdm-num">0.075</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
              <tr>
                <td><code>recursive-cache-hit</code> (Unbound)</td>
                <td class="sdm-num">2,999.99</td>
                <td class="sdm-num">0.036</td>
                <td class="sdm-num">0.051</td>
                <td class="sdm-num">0.063</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
              <tr>
                <td><code>recursive-miss-fwd</code> (rdns)</td>
                <td class="sdm-num">2,999.99</td>
                <td class="sdm-num">0.131</td>
                <td class="sdm-num">0.195</td>
                <td class="sdm-num">0.303</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
              <tr>
                <td><code>recursive-miss-fwd</code> (Unbound)</td>
                <td class="sdm-num">2,999.99</td>
                <td class="sdm-num">0.089</td>
                <td class="sdm-num">0.143</td>
                <td class="sdm-num">0.255</td>
                <td class="sdm-num">3 / 3</td>
              </tr>
            </tbody>
          </table>
        </div>

        <p class="sdm-bench-footnote">
          Source: clean commit <code>6cd9eb4</code> (<code>v1.18.0</code> baseline, peak
          <code>VmHWM</code> 15.8 MiB authority / 142.4 MiB resolver). Offered cap is a fixed-load
          gate, not an extrapolated ceiling.
          <a :href="withBase('/benchmarks')">
            Read full methodology, saturation curves, and provenance manifests.
          </a>
        </p>
      </div>
    </section>

    <section class="sdm-section">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Quick Installation</span>
          <h2 class="sdm-section-title">Deploy in minutes with Compose, Helm, OCI, or systemd</h2>
          <p class="sdm-section-sub">
            Every release ships verified Linux binaries, multi-arch GHCR images, CycloneDX SBOMs,
            and SHA-256 checksums.
          </p>
        </div>

        <div class="sdm-install-box">
          <slot name="install" />
        </div>

        <div class="sdm-install-links">
          <a :href="withBase('/install')">Full Installation Guide</a>
          <a :href="withBase('/operations')">Operations &amp; Hardening</a>
          <a :href="withBase('/backup-restore')">PostgreSQL Backup &amp; Restore</a>
        </div>
      </div>
    </section>

    <section class="sdm-section sdm-section-alt sdm-section-last">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Limits</span>
          <h2 class="sdm-section-title">Off by default, and not supported</h2>
          <p class="sdm-section-sub">
            <code>GET /api/v1/capabilities</code> reports which transports and roles a running
            server has enabled.
          </p>
        </div>

        <div class="sdm-scope-grid">
          <div class="sdm-scope-card">
            <span class="sdm-scope-pill sdm-scope-pill-ok">Off until configured</span>
            <ul class="sdm-scope-list">
              <li>
                <strong>Transfers and updates:</strong> AXFR, IXFR, NOTIFY and RFC 2136 UPDATE
                answer <code>NOTIMP</code> until <code>[authoritative.transfer]</code> is enabled.
              </li>
              <li>
                <strong>DNSSEC signing:</strong> online signing is opt-in per zone, with Ed25519
                (algorithm 15) or ECDSA P-256 (algorithm 13).
              </li>
              <li>
                <strong>EDNS options:</strong> NSID and Client Subnet are off; Client Subnet answers
                with scope 0.
              </li>
            </ul>
          </div>

          <div class="sdm-scope-card">
            <span class="sdm-scope-pill sdm-scope-pill-out">Not supported</span>
            <ul class="sdm-scope-list">
              <li>
                <strong>DNS:</strong> class IN only. RPZ matches QNAME triggers only. One encrypted
                forwarder transport at a time. The validator is not a complete validating resolver.
              </li>
              <li>
                <strong>Keys:</strong> no HSM or PKCS#11. Signing keys are files in a private key
                directory, optionally encrypted with AES-256-GCM.
              </li>
              <li>
                <strong>Management:</strong> two roles, admin and readonly, with optional per-zone
                token scope. Import accepts the JSON export format, not BIND master files.
              </li>
              <li>
                <strong>Sandbox:</strong> Landlock on Linux 5.13 and later, Capsicum on FreeBSD, no
                seccomp filter, no sandbox on macOS.
              </li>
            </ul>
          </div>
        </div>

        <div class="sdm-install-links">
          <a :href="withBase('/compare')">Compare with Unbound, BIND, PowerDNS &amp; CoreDNS</a>
          <a :href="withBase('/RFC_COMPLIANCE')">RFC Compliance Matrix</a>
          <a :href="withBase('/ROADMAP')">Roadmap</a>
        </div>
      </div>
    </section>
  </div>
</template>
