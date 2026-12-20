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
            <span>v2.7.3 · Rust · MIT · 141/141 Specs Verified</span>
          </a>
          <h1 class="sdm-hero-title">
            Authoritative &amp; Recursive DNS,
            <span class="sdm-hero-accent">Engineered for Production.</span>
          </h1>
          <p class="sdm-hero-lead">
            Secure DNS Manager builds on the <strong>rDNS</strong> Rust engine with a PostgreSQL
            control plane, four-surface management parity (OpenAPI 3.1 REST, CLI, stdio MCP, and
            WCAG 2.2 AA React UI), tamper-evident SHA-256 audit logging, and SLSA-attested releases.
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

        <div class="sdm-stats-grid" aria-label="Verified engineering metrics">
          <div class="sdm-stat">
            <div class="sdm-stat-value">0.043 ms</div>
            <div class="sdm-stat-label">Authoritative TCP p50</div>
            <div class="sdm-stat-meta">0.077 ms p99 · Linux ubuntu-24.04</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">15.8 MiB</div>
            <div class="sdm-stat-label">Authority peak VmHWM</div>
            <div class="sdm-stat-meta">12.9 MiB cgroup · 18/18 lossless</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">141 / 141</div>
            <div class="sdm-stat-label">Verified specifications</div>
            <div class="sdm-stat-meta">100% verified · all 9 layers at 100%</div>
          </div>
          <div class="sdm-stat">
            <div class="sdm-stat-value">4 Surfaces</div>
            <div class="sdm-stat-label">REST · CLI · MCP · React UI</div>
            <div class="sdm-stat-meta">43 managed RR types · 1 contract</div>
          </div>
        </div>
      </div>
    </section>

    <section class="sdm-section">
      <div class="sdm-container">
        <div class="sdm-release-card">
          <div class="sdm-release-top">
            <div class="sdm-release-heading">
              <span class="sdm-badge">LATEST · v2.7.3</span>
              <span class="sdm-release-title">
                Full Protocol Conformance: DoH, DoT Upstream, AXFR/IXFR/NOTIFY/TSIG &amp; Online DNSSEC Signing
              </span>
            </div>
            <a
              class="sdm-release-link"
              href="https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v2.7.3"
            >
              Release notes &amp; artifacts
            </a>
          </div>
          <ul class="sdm-release-list">
            <li>
              <strong>Encrypted Transports (RFC 7858 &amp; RFC 8484):</strong>
              strict-PKIX DNS-over-TLS upstream forwarding (<code>[[resolver.dot_forwarders]]</code>)
              with hedged failover and ALPN <code>"dot"</code>, plus an HTTPS DNS-over-HTTPS
              listener (<code>[listeners.doh]</code>) serving <code>GET</code>/<code>POST</code>
              <code>application/dns-message</code> with <code>Cache-Control: max-age</code> and hot certificate reload.
            </li>
            <li>
              <strong>Zone Transfers, NOTIFY &amp; TSIG (RFC 5936 / 1995 / 1996 / 8945):</strong>
              opt-in fail-closed <code>[authoritative.transfer]</code> with multi-message TCP/DoT
              AXFR, bounded serial-journal IXFR with automatic AXFR fallback, inbound/outbound
              NOTIFY, and <code>HMAC-SHA256</code>/<code>384</code>/<code>512</code> TSIG chaining.
            </li>
            <li>
              <strong>Online Authoritative DNSSEC Signing (RFC 4035 / 5155 / 6781):</strong>
              opt-in <code>[authoritative.dnssec]</code> supporting Ed25519 (alg 15) and ECDSA
              P-256 (alg 13), persistent <code>0600</code> KSK/ZSK key bundles, NSEC/NSEC3/Opt-Out
              synthesis, DS export, RFC 6781 rollover, and scheduled periodic re-signing.
            </li>
            <li>
              <strong>EDNS Conformance &amp; 141/141 Baseline:</strong> RFC 7873/9018 DNS Cookies,
              RFC 8914 Extended DNS Errors, RFC 7828 TCP keepalive, RFC 5001 NSID, RFC 6672 DNAME,
              RFC 8659 CAA, and all <code>141 / 141</code> specification requirements verified.
            </li>
          </ul>
        </div>
      </div>
    </section>

    <section class="sdm-section sdm-section-alt">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Core Capabilities</span>
          <h2 class="sdm-section-title">Memory-safe DNS core with zero operational guesswork</h2>
          <p class="sdm-section-sub">
            Every feature is documented alongside its measured limits and verified in isolated CI
            pipelines before release.
          </p>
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
              QNAME minimization, 256-shard serve-stale cache, and <code>rustls</code>
              DNS-over-TLS.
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
            <h3 class="sdm-card-title">Four-Surface Management Parity</h3>
            <p class="sdm-card-body">
              Versioned OpenAPI 3.1 REST API, <code>rdns-admin</code> CLI, stdio MCP server, and
              WCAG 2.2 AA React UI share strong <code>ETag</code> concurrency, admin-only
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
            <h3 class="sdm-card-title">Attested Enterprise Supply Chain</h3>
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
              <code>VmHWM</code> memory sampling, interleaved Unbound control runs, and
              control-normalized cross-cloud regression checks.
            </p>
          </article>
        </div>
      </div>
    </section>

    <section class="sdm-section">
      <div class="sdm-container">
        <div class="sdm-section-head">
          <span class="sdm-kicker">Architecture</span>
          <h2 class="sdm-section-title">One contract, four surfaces, strict 10-domain isolation</h2>
          <p class="sdm-section-sub">
            The query data path answers strictly from memory with zero database calls. All
            management clients talk exclusively to the authenticated REST API, enforced in CI by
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
                MCP 2025-03-26 annotations, strict schemas, single-send write safety, typed outputs.
              </div>
            </div>
            <div class="sdm-surface-card">
              <div class="sdm-surface-tag">SURFACE 04 · WEB</div>
              <div class="sdm-surface-name">React Web Console</div>
              <div class="sdm-surface-desc">
                WCAG 2.2 AA audited, English/Italian UI, 43 record editors, cache &amp; diagnostics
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
            <div class="sdm-arch-layer-title">rDNS Memory-Safe Engine (UDP / TCP / DoT)</div>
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
          <h2 class="sdm-section-title">Dedicated Linux baseline (18/18 lossless)</h2>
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
          <span class="sdm-kicker">Transparent Boundaries</span>
          <h2 class="sdm-section-title">What is verified today vs explicitly out of scope</h2>
          <p class="sdm-section-sub">
            Unsupported features return explicit status codes and are reported transparently by
            <code>GET /api/v1/capabilities</code>.
          </p>
        </div>

        <div class="sdm-scope-grid">
          <div class="sdm-scope-card">
            <span class="sdm-scope-pill sdm-scope-pill-ok">VERIFIED IN v2.0.0</span>
            <ul class="sdm-scope-list">
              <li>
                <strong>Authoritative &amp; Recursive DNS:</strong> UDP, TCP, DoT
                (<code>rustls</code>), PostgreSQL <code>LISTEN/NOTIFY</code> hot reload, root
                priming, QNAME minimization, DNS64, serve-stale.
              </li>
              <li>
                <strong>Policy &amp; Defense:</strong> Fail-closed RPZ with precedence and per-zone
                overrides, sharded RRL, IPv6 <code>/64</code> stream caps, Capsicum and Linux
                process hardening.
              </li>
              <li>
                <strong>Management &amp; Compliance:</strong> REST/CLI/MCP/UI parity over 43 RR
                types, strong ETag, Idempotency-Key, SHA-256 hash-chained audit, backup/restore
                scripts, Helm chart, SLSA + SBOM.
              </li>
            </ul>
          </div>

          <div class="sdm-scope-card">
            <span class="sdm-scope-pill sdm-scope-pill-out">INTENTIONALLY OUT OF SCOPE (v2.0)</span>
            <ul class="sdm-scope-list">
              <li>
                <strong>Legacy Zone Transfers &amp; Dynamic Updates:</strong> AXFR/IXFR, DNS NOTIFY,
                and RFC 2136 DNS UPDATE return <code>NOTIMP</code> and cannot mutate zones.
              </li>
              <li>
                <strong>Online DNSSEC Signing:</strong> Pre-signed DS/DNSKEY/RRSIG/NSEC/NSEC3
                records are stored and served; automated online signing and key rollover are not
                implemented.
              </li>
              <li>
                <strong>Additional Transports:</strong> DNS-over-HTTPS (RFC 8484) and DNS-over-QUIC
                (RFC 9250) are reported as <code>unsupported</code> in
                <code>/api/v1/capabilities</code>.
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
