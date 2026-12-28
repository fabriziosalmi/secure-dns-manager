<script setup lang="ts">
import { useData, withBase } from 'vitepress'

const { theme } = useData()

const facts = [
  {
    title: 'DNS',
    items: [
      'Authoritative zones from RFC 1035 files or PostgreSQL, reloaded without a restart.',
      'Recursive resolution from the root with QNAME minimization, or through forwarders.',
      'UDP, TCP, DoT, DoH and DoQ, as listeners and as forwarders.',
      'DNSSEC validation, and opt-in online signing with key rollover.',
      'RPZ, response rate limiting, a serve-stale cache and DNS64.'
    ]
  },
  {
    title: 'Management',
    items: [
      'One REST API (OpenAPI 3.1), used by the rdns-admin CLI, the MCP adapter and the web UI.',
      'ETag concurrency, Idempotency-Key retries, and import with a preview step.',
      'Zone transfers, NOTIFY, TSIG and dynamic updates, off until configured.'
    ]
  },
  {
    title: 'Security',
    items: [
      'Bearer tokens with admin and readonly roles, optional expiry and per-zone scope.',
      'Every committed change writes a SHA-256 hash-chained audit row in the same transaction.',
      'The server connects as a database role that cannot change or empty the audit table.',
      'Privilege drop after binding, then Landlock on Linux or Capsicum on FreeBSD.'
    ]
  },
  {
    title: 'Packaging',
    items: [
      'Linux x86_64 and aarch64 archives, multi-arch OCI images, a Helm chart and a Compose stack.',
      'SLSA build provenance, CycloneDX SBOMs and SHA256SUMS for each release.'
    ]
  }
]

const limits = [
  'Transfers, NOTIFY and RFC 2136 updates answer NOTIMP until [authoritative.transfer] is enabled.',
  'Signing supports Ed25519 (algorithm 15), ECDSA P-256 (algorithm 13) and RSA/SHA-256 (algorithm 8); there is no HSM or PKCS#11 support.',
  'Automatic rollover of DNSSEC trust anchors (RFC 5011) is off until dnssec_trust_anchor_state_file is set.',
  'Class IN only. RPZ parses qname, client-ip, ip, nsdname and nsip triggers (listeners enforce qname, client-ip and ip; nsdname/nsip are engine-level). Global encrypted forwarders fail over across configured transports (DoQ -> DoH -> DoT) without plain-DNS fallback.',
  'Two roles, admin and readonly. Import accepts the JSON export format and BIND zone files with $GENERATE (up to 65,536 records per directive) and without $INCLUDE.',
  'Linux confinement is Landlock (kernel 5.13+) plus a seccomp-bpf denylist on x86_64/aarch64; FreeBSD uses Capsicum; macOS has no sandbox.'
]

const bench = [
  { profile: 'Authoritative UDP', server: 'rdns', p50: '0.044', p99: '0.087' },
  { profile: 'Authoritative TCP', server: 'rdns', p50: '0.043', p99: '0.077' },
  { profile: 'Recursive cache hit', server: 'rdns', p50: '0.038', p99: '0.075' },
  { profile: 'Recursive cache hit', server: 'Unbound', p50: '0.036', p99: '0.063' },
  { profile: 'Forwarded cache miss', server: 'rdns', p50: '0.131', p99: '0.303' },
  { profile: 'Forwarded cache miss', server: 'Unbound', p50: '0.089', p99: '0.255' }
]
</script>

<template>
  <div class="sdm-page">
    <section class="sdm-hero">
      <div class="sdm-container">
        <a class="sdm-version" :href="theme.releaseUrl">Version {{ theme.version }}</a>
        <h1 class="sdm-title">
          An authoritative and recursive DNS server in Rust, managed through one REST API
        </h1>
        <p class="sdm-lead">
          Secure DNS Manager serves zones from files or PostgreSQL and resolves over UDP, TCP, DoT,
          DoH and DoQ. The CLI, the MCP adapter and the web UI use the same API, and every change
          is recorded in a hash-chained audit log. MIT licensed.
        </p>
        <div class="sdm-actions">
          <a class="sdm-btn sdm-btn-primary" :href="withBase('/install')">Install</a>
          <a class="sdm-btn sdm-btn-secondary" :href="withBase('/features')">Features and limits</a>
          <a class="sdm-link" href="https://github.com/fabriziosalmi/secure-dns-manager">
            Source on GitHub
          </a>
        </div>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-what">
      <div class="sdm-container">
        <h2 id="sdm-what" class="sdm-h2">What it does</h2>
        <div class="sdm-facts">
          <div v-for="group in facts" :key="group.title" class="sdm-fact-group">
            <h3 class="sdm-h3">{{ group.title }}</h3>
            <ul class="sdm-list">
              <li v-for="item in group.items" :key="item">{{ item }}</li>
            </ul>
          </div>
        </div>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-limits">
      <div class="sdm-container">
        <h2 id="sdm-limits" class="sdm-h2">Limits</h2>
        <ul class="sdm-list sdm-limits">
          <li v-for="item in limits" :key="item">{{ item }}</li>
        </ul>
        <p class="sdm-more">
          <a :href="withBase('/features')">Features and limits</a> and
          <a :href="withBase('/RFC_COMPLIANCE')">RFC conformance</a> give the detail.
        </p>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-start">
      <div class="sdm-container">
        <h2 id="sdm-start" class="sdm-h2">Quick start</h2>
        <div class="vp-doc sdm-install">
          <slot name="install" />
        </div>
        <p class="sdm-more">
          Systemd, FreeBSD and source builds are in the
          <a :href="withBase('/install')">installation guide</a>.
        </p>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-measure">
      <div class="sdm-container">
        <h2 id="sdm-measure" class="sdm-h2">Measurements</h2>
        <p class="sdm-text">
          Latency at a fixed offered load of 3,000 queries per second, measured on version 1.18.0
          (commit <code>6cd9eb4</code>) on a GitHub-hosted <code>ubuntu-24.04</code> runner. Each
          service ran in a container limited to 2 CPUs and 1 GiB, with Unbound 1.26.2 as the
          control, and all 18 samples completed without loss. This is a latency check at low load,
          not a capacity figure, and it has not been repeated on the current release.
        </p>
        <table class="sdm-table">
          <thead>
            <tr>
              <th scope="col">Profile</th>
              <th scope="col">Server</th>
              <th scope="col" class="sdm-num">p50 (ms)</th>
              <th scope="col" class="sdm-num">p99 (ms)</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in bench" :key="row.profile + row.server">
              <td data-label="Profile">{{ row.profile }}</td>
              <td data-label="Server">{{ row.server }}</td>
              <td data-label="p50 (ms)" class="sdm-num">{{ row.p50 }}</td>
              <td data-label="p99 (ms)" class="sdm-num">{{ row.p99 }}</td>
            </tr>
          </tbody>
        </table>
        <p class="sdm-more">
          Method, saturation runs and manifests: <a :href="withBase('/benchmarks')">Benchmarks</a>.
        </p>
      </div>
    </section>
  </div>
</template>
