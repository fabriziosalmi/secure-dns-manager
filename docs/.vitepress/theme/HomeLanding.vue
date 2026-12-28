<script setup lang="ts">
import { computed } from 'vue'
import { useData, withBase } from 'vitepress'

const { theme, lang } = useData()

const isIt = computed(() => lang.value.toLowerCase().startsWith('it'))
const prefix = computed(() => (isIt.value ? '/it' : ''))

const copyByLocale = {
  en: {
    versionLabel: 'Version',
    heroTitle: 'An authoritative and recursive DNS server in Rust, managed through one REST API',
    heroLead:
      'Secure DNS Manager serves zones from files or PostgreSQL and resolves over UDP, TCP, DoT, DoH and DoQ. The CLI, the MCP adapter and the web UI use the same API, and every change is recorded in a hash-chained audit log. MIT licensed.',
    ctaInstall: 'Install',
    ctaFeatures: 'Features and limits',
    ctaSource: 'Source on GitHub',
    whatTitle: 'What it does',
    limitsTitle: 'Limits',
    limitsMorePrefix: '',
    limitsMoreFeatures: 'Features and limits',
    limitsMoreMid: 'and',
    limitsMoreRfc: 'RFC conformance',
    limitsMoreSuffix: 'give the detail.',
    startTitle: 'Quick start',
    startMorePrefix: 'Systemd, FreeBSD and source builds are in the',
    startMoreLink: 'installation guide',
    startMoreSuffix: '.',
    measureTitle: 'Measurements',
    measureTextPre:
      'Latency at a fixed offered load of 3,000 queries per second, measured on version 1.18.0 (commit ',
    measureTextMid: ') on a GitHub-hosted ',
    measureTextPost:
      ' runner. Each service ran in a container limited to 2 CPUs and 1 GiB, with Unbound 1.26.2 as the control, and all 18 samples completed without loss. This is a latency check at low load, not a capacity figure, and it has not been repeated on the current release.',
    colProfile: 'Profile',
    colServer: 'Server',
    colP50: 'p50 (ms)',
    colP99: 'p99 (ms)',
    benchMorePrefix: 'Method, saturation runs and manifests:',
    benchMoreLink: 'Benchmarks',
    facts: [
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
    ],
    limits: [
      'Transfers, NOTIFY and RFC 2136 updates answer NOTIMP until [authoritative.transfer] is enabled.',
      'Signing supports Ed25519 (algorithm 15), ECDSA P-256 (algorithm 13) and RSA/SHA-256 (algorithm 8); there is no HSM or PKCS#11 support.',
      'Automatic rollover of DNSSEC trust anchors (RFC 5011) is off until dnssec_trust_anchor_state_file is set.',
      'Class IN only. RPZ enforces qname, client-ip, ip, nsdname and nsip triggers. Global encrypted forwarders fail over across configured transports (DoQ -> DoH -> DoT) without plain-DNS fallback.',
      'Two roles, admin and readonly. Import accepts the JSON export format and BIND zone files with $GENERATE (up to 65,536 records per directive) and without $INCLUDE.',
      'Linux confinement is Landlock (kernel 5.13+) plus a seccomp-bpf denylist on x86_64/aarch64; FreeBSD uses Capsicum; macOS has no sandbox.'
    ],
    bench: [
      { profile: 'Authoritative UDP', server: 'rdns', p50: '0.044', p99: '0.087' },
      { profile: 'Authoritative TCP', server: 'rdns', p50: '0.043', p99: '0.077' },
      { profile: 'Recursive cache hit', server: 'rdns', p50: '0.038', p99: '0.075' },
      { profile: 'Recursive cache hit', server: 'Unbound', p50: '0.036', p99: '0.063' },
      { profile: 'Forwarded cache miss', server: 'rdns', p50: '0.131', p99: '0.303' },
      { profile: 'Forwarded cache miss', server: 'Unbound', p50: '0.089', p99: '0.255' }
    ]
  },
  it: {
    versionLabel: 'Versione',
    heroTitle: 'Un server DNS autoritativo e ricorsivo in Rust, gestito tramite un\'unica REST API',
    heroLead:
      'Secure DNS Manager serve zone da file o PostgreSQL e risolve su UDP, TCP, DoT, DoH e DoQ. La CLI, l\'adattatore MCP e la web UI usano la stessa API, e ogni modifica viene registrata in un audit log con catena di hash. Licenza MIT.',
    ctaInstall: 'Installazione',
    ctaFeatures: 'Funzionalità e limiti',
    ctaSource: 'Codice su GitHub',
    whatTitle: 'Cosa fa',
    limitsTitle: 'Limiti',
    limitsMorePrefix: 'Per i dettagli vedi',
    limitsMoreFeatures: 'Funzionalità e limiti',
    limitsMoreMid: 'e',
    limitsMoreRfc: 'Conformità RFC',
    limitsMoreSuffix: '.',
    startTitle: 'Avvio rapido',
    startMorePrefix: 'Systemd, FreeBSD e compilazione da sorgente sono nella',
    startMoreLink: 'guida all\'installazione',
    startMoreSuffix: '.',
    measureTitle: 'Misurazioni',
    measureTextPre:
      'Latenza a carico fisso di 3.000 query al secondo, misurata sulla versione 1.18.0 (commit ',
    measureTextMid: ') su un runner GitHub-hosted ',
    measureTextPost:
      '. Ogni servizio girava in un container limitato a 2 CPU e 1 GiB, con Unbound 1.26.2 come controllo, e tutti i 18 campioni sono stati completati senza perdite. Questa è una verifica di latenza a basso carico, non un dato di capacità, e non è stata ripetuta sulla release attuale.',
    colProfile: 'Profilo',
    colServer: 'Server',
    colP50: 'p50 (ms)',
    colP99: 'p99 (ms)',
    benchMorePrefix: 'Metodo, test di saturazione e manifest:',
    benchMoreLink: 'Benchmark',
    facts: [
      {
        title: 'DNS',
        items: [
          'Zone autoritative da file RFC 1035 o PostgreSQL, ricaricate senza riavvio.',
          'Risoluzione ricorsiva dalla root con QNAME minimization o tramite forwarder.',
          'UDP, TCP, DoT, DoH e DoQ, sia come listener sia come forwarder.',
          'Validazione DNSSEC e firma online opt-in con rollover delle chiavi.',
          'RPZ, response rate limiting, cache serve-stale e DNS64.'
        ]
      },
      {
        title: 'Gestione',
        items: [
          'Un\'unica REST API (OpenAPI 3.1), usata dalla CLI rdns-admin, dall\'adattatore MCP e dalla web UI.',
          'Concorrenza tramite ETag, retry con Idempotency-Key e importazione con anteprima.',
          'Trasferimenti di zona, NOTIFY, TSIG e aggiornamenti dinamici, disattivati finché non vengono configurati.'
        ]
      },
      {
        title: 'Sicurezza',
        items: [
          'Bearer token con ruoli admin e readonly, scadenza opzionale e scope per zona.',
          'Ogni modifica confermata scrive una riga di audit con catena di hash SHA-256 nella stessa transazione.',
          'Il server si connette con un ruolo database che non può modificare o svuotare la tabella di audit.',
          'Riduzione dei privilegi dopo il bind, poi Landlock su Linux o Capsicum su FreeBSD.'
        ]
      },
      {
        title: 'Pacchettizzazione',
        items: [
          'Archivi Linux x86_64 e aarch64, immagini OCI multi-arch, Helm chart e stack Compose.',
          'Provenance SLSA, SBOM CycloneDX e SHA256SUMS per ogni release.'
        ]
      }
    ],
    limits: [
      'Trasferimenti, NOTIFY e aggiornamenti RFC 2136 rispondono NOTIMP finché [authoritative.transfer] non è abilitato.',
      'La firma supporta Ed25519 (algoritmo 15), ECDSA P-256 (algoritmo 13) e RSA/SHA-256 (algoritmo 8); non c\'è supporto HSM o PKCS#11.',
      'Il rollover automatico dei trust anchor DNSSEC (RFC 5011) è disattivato finché dnssec_trust_anchor_state_file non è impostato.',
      'Solo classe IN. RPZ applica trigger qname, client-ip, ip, nsdname e nsip. I forwarder globali cifrati fanno failover sui trasporti configurati (DoQ -> DoH -> DoT) senza fallback su DNS in chiaro.',
      'Due ruoli, admin e readonly. L\'importazione accetta il formato JSON esportato e i file di zona BIND con $GENERATE (fino a 65.536 record per direttiva) e senza $INCLUDE.',
      'Il confinamento su Linux usa Landlock (kernel 5.13+) più una denylist seccomp-bpf su x86_64/aarch64; FreeBSD usa Capsicum; macOS non ha sandbox.'
    ],
    bench: [
      { profile: 'Autoritativo UDP', server: 'rdns', p50: '0.044', p99: '0.087' },
      { profile: 'Autoritativo TCP', server: 'rdns', p50: '0.043', p99: '0.077' },
      { profile: 'Ricorsivo cache hit', server: 'rdns', p50: '0.038', p99: '0.075' },
      { profile: 'Ricorsivo cache hit', server: 'Unbound', p50: '0.036', p99: '0.063' },
      { profile: 'Inoltrato cache miss', server: 'rdns', p50: '0.131', p99: '0.303' },
      { profile: 'Inoltrato cache miss', server: 'Unbound', p50: '0.089', p99: '0.255' }
    ]
  }
} as const

const copy = computed(() => (isIt.value ? copyByLocale.it : copyByLocale.en))
</script>

<template>
  <div class="sdm-page">
    <section class="sdm-hero">
      <div class="sdm-container">
        <a class="sdm-version" :href="theme.releaseUrl">{{ copy.versionLabel }} {{ theme.version }}</a>
        <h1 class="sdm-title">
          {{ copy.heroTitle }}
        </h1>
        <p class="sdm-lead">
          {{ copy.heroLead }}
        </p>
        <div class="sdm-actions">
          <a class="sdm-btn sdm-btn-primary" :href="withBase(`${prefix}/install`)">{{ copy.ctaInstall }}</a>
          <a class="sdm-btn sdm-btn-secondary" :href="withBase(`${prefix}/features`)">{{ copy.ctaFeatures }}</a>
          <a class="sdm-link" href="https://github.com/fabriziosalmi/secure-dns-manager">
            {{ copy.ctaSource }}
          </a>
        </div>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-what">
      <div class="sdm-container">
        <h2 id="sdm-what" class="sdm-h2">{{ copy.whatTitle }}</h2>
        <div class="sdm-facts">
          <div v-for="group in copy.facts" :key="group.title" class="sdm-fact-group">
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
        <h2 id="sdm-limits" class="sdm-h2">{{ copy.limitsTitle }}</h2>
        <ul class="sdm-list sdm-limits">
          <li v-for="item in copy.limits" :key="item">{{ item }}</li>
        </ul>
        <p class="sdm-more">
          <template v-if="copy.limitsMorePrefix">{{ copy.limitsMorePrefix }} </template>
          <a :href="withBase(`${prefix}/features`)">{{ copy.limitsMoreFeatures }}</a>
          {{ copy.limitsMoreMid }}
          <a :href="withBase(`${prefix}/RFC_COMPLIANCE`)">{{ copy.limitsMoreRfc }}</a>
          {{ copy.limitsMoreSuffix }}
        </p>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-start">
      <div class="sdm-container">
        <h2 id="sdm-start" class="sdm-h2">{{ copy.startTitle }}</h2>
        <div class="vp-doc sdm-install">
          <slot name="install" />
        </div>
        <p class="sdm-more">
          {{ copy.startMorePrefix }}
          <a :href="withBase(`${prefix}/install`)">{{ copy.startMoreLink }}</a>{{ copy.startMoreSuffix }}
        </p>
      </div>
    </section>

    <section class="sdm-section" aria-labelledby="sdm-measure">
      <div class="sdm-container">
        <h2 id="sdm-measure" class="sdm-h2">{{ copy.measureTitle }}</h2>
        <p class="sdm-text">
          {{ copy.measureTextPre }}<code>6cd9eb4</code>{{ copy.measureTextMid }}<code>ubuntu-24.04</code>{{ copy.measureTextPost }}
        </p>
        <table class="sdm-table">
          <thead>
            <tr>
              <th scope="col">{{ copy.colProfile }}</th>
              <th scope="col">{{ copy.colServer }}</th>
              <th scope="col" class="sdm-num">{{ copy.colP50 }}</th>
              <th scope="col" class="sdm-num">{{ copy.colP99 }}</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="row in copy.bench" :key="row.profile + row.server">
              <td :data-label="copy.colProfile">{{ row.profile }}</td>
              <td :data-label="copy.colServer">{{ row.server }}</td>
              <td :data-label="copy.colP50" class="sdm-num">{{ row.p50 }}</td>
              <td :data-label="copy.colP99" class="sdm-num">{{ row.p99 }}</td>
            </tr>
          </tbody>
        </table>
        <p class="sdm-more">
          {{ copy.benchMorePrefix }} <a :href="withBase(`${prefix}/benchmarks`)">{{ copy.benchMoreLink }}</a>.
        </p>
      </div>
    </section>
  </div>
</template>
