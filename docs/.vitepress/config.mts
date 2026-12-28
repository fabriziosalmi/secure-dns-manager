import { readFileSync } from 'node:fs'
import { defineConfig } from 'vitepress'

// The released version is the [package] version in Cargo.toml; nothing on the
// site repeats it by hand.
const cargoToml = readFileSync(new URL('../../Cargo.toml', import.meta.url), 'utf8')
const version = /^\[package\][^[]*?^version\s*=\s*"([^"]+)"/ms.exec(cargoToml)?.[1]
if (!version) throw new Error('docs: no [package] version in Cargo.toml')
const releaseUrl = `https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v${version}`
const repoUrl = 'https://github.com/fabriziosalmi/secure-dns-manager'

const basePath = '/secure-dns-manager/'
const siteUrl = `https://fabriziosalmi.github.io${basePath}`
const ogImage = `${siteUrl}og-card.png`
const descriptionEn =
  'Authoritative and recursive DNS server in Rust, managed through one REST API, with a CLI, an MCP adapter, a web UI and a hash-chained audit log.'
const descriptionIt =
  'Server DNS autoritativo e ricorsivo in Rust, gestito tramite un\'unica REST API, con CLI, adattatore MCP, web UI e audit log con catena di hash.'

// Supported non-default locales. Add future languages here (e.g. 'fr', 'de', 'es', 'pt', 'zh', 'ja', 'ru')
// and register their VitePress locale config below.
const extraLocales = ['it'] as const

const softwareLdJson = JSON.stringify({
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'Secure DNS Manager',
  applicationCategory: 'NetworkApplication',
  operatingSystem: 'Linux',
  softwareVersion: version,
  license: 'https://opensource.org/licenses/MIT',
  url: siteUrl,
  codeRepository: repoUrl,
  description: descriptionEn,
  author: {
    '@type': 'Person',
    name: 'Fabrizio Salmi',
    url: 'https://github.com/fabriziosalmi'
  },
  offers: {
    '@type': 'Offer',
    price: '0',
    priceCurrency: 'USD'
  }
})

// Automatic first-visit browser/OS language detection for static GitHub Pages.
// Respects explicit user preference stored in localStorage['rdns-docs-lang'] and skips crawlers.
const langAutoDetectScript = `(function () {
  try {
    var base = '${basePath}';
    var supported = ${JSON.stringify(extraLocales)};
    var storageKey = 'rdns-docs-lang';
    var ua = (navigator.userAgent || '').toLowerCase();
    if (/bot|crawl|spider|slurp|mediapartners|facebookexternalhit|lighthouse/.test(ua)) return;
    var path = window.location.pathname;
    if (path.indexOf(base) !== 0) return;
    var rel = path.slice(base.length);
    for (var i = 0; i < supported.length; i++) {
      var code = supported[i];
      if (rel === code || rel.indexOf(code + '/') === 0) return;
    }
    var saved = window.localStorage.getItem(storageKey);
    if (saved) return;
    var langs = navigator.languages && navigator.languages.length ? navigator.languages : [navigator.language || ''];
    for (var j = 0; j < langs.length; j++) {
      var tag = String(langs[j] || '').toLowerCase().split('-')[0];
      if (tag === 'en') {
        window.localStorage.setItem(storageKey, 'en');
        return;
      }
      if (supported.indexOf(tag) !== -1) {
        window.localStorage.setItem(storageKey, tag);
        var target = base + tag + '/' + rel + window.location.search + window.location.hash;
        window.location.replace(target);
        return;
      }
    }
  } catch (e) {}
})();`

export default defineConfig({
  title: 'Secure DNS Manager',
  description: descriptionEn,
  base: basePath,
  cleanUrls: true,
  ignoreDeadLinks: false,
  appearance: true,
  lastUpdated: true,
  sitemap: {
    hostname: siteUrl
  },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: `${basePath}favicon.svg` }],
    [
      'link',
      {
        rel: 'preload',
        href: `${basePath}fonts/inter-5.3.0/inter-latin-wght-normal.woff2`,
        as: 'font',
        type: 'font/woff2',
        crossorigin: ''
      }
    ],
    [
      'link',
      {
        rel: 'preload',
        href: `${basePath}fonts/jetbrains-mono-5.3.0/jetbrains-mono-latin-wght-normal.woff2`,
        as: 'font',
        type: 'font/woff2',
        crossorigin: ''
      }
    ],
    ['meta', { name: 'theme-color', content: '#2563eb' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'Secure DNS Manager' }],
    ['meta', { property: 'og:title', content: 'Secure DNS Manager | Rust DNS server with one management API' }],
    ['meta', { property: 'og:image', content: ogImage }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:title', content: 'Secure DNS Manager | Rust DNS server with one management API' }],
    ['meta', { name: 'twitter:image', content: ogImage }],
    ['script', { type: 'application/ld+json' }, softwareLdJson],
    ['script', {}, langAutoDetectScript]
  ],
  markdown: {
    config(md) {
      // Label every body cell with its column name, so narrow screens can show
      // table rows as cards (custom.css) without client-side JavaScript.
      md.core.ruler.push('table_data_labels', (state) => {
        let headers: string[] = []
        let inHead = false
        let col = 0
        const tokens = state.tokens
        for (let i = 0; i < tokens.length; i++) {
          const t = tokens[i]
          if (t.type === 'thead_open') {
            inHead = true
            headers = []
          } else if (t.type === 'thead_close') {
            inHead = false
          } else if (t.type === 'tr_open') {
            col = 0
          } else if (t.type === 'th_open' && inHead) {
            const inline = tokens[i + 1]
            const text = (inline?.children ?? [])
              .filter((c) => c.type === 'text' || c.type === 'code_inline')
              .map((c) => c.content)
              .join('')
              .trim()
            headers.push(text)
          } else if (t.type === 'td_open') {
            const label = headers[col]
            if (label) t.attrSet('data-label', label)
            col++
          }
        }
      })
    }
  },
  transformHead({ pageData }) {
    const cleanPath = pageData.relativePath
      .replace(/(?:^|\/)index\.md$/, '')
      .replace(/\.md$/, '')
    const canonical = cleanPath ? `${siteUrl}${cleanPath}` : siteUrl
    const basePage = cleanPath.replace(/^(it)(?:\/|$)/, '').replace(/\/$/, '')
    const enUrl = basePage ? `${siteUrl}${basePage}` : siteUrl
    const itUrl = basePage ? `${siteUrl}it/${basePage}` : `${siteUrl}it/`
    const isIt = cleanPath === 'it' || cleanPath.startsWith('it/')
    const fallbackDescription = isIt ? descriptionIt : descriptionEn
    return [
      ['link', { rel: 'canonical', href: canonical }],
      ['link', { rel: 'alternate', hreflang: 'en', href: enUrl }],
      ['link', { rel: 'alternate', hreflang: 'it', href: itUrl }],
      ['link', { rel: 'alternate', hreflang: 'x-default', href: enUrl }],
      ['meta', { property: 'og:url', content: canonical }],
      ['meta', { property: 'og:locale', content: isIt ? 'it_IT' : 'en_US' }],
      ['meta', { property: 'og:description', content: pageData.description || fallbackDescription }],
      ['meta', { name: 'twitter:description', content: pageData.description || fallbackDescription }]
    ]
  },
  locales: {
    root: {
      label: 'English',
      lang: 'en-US',
      description: descriptionEn,
      themeConfig: {
        nav: [
          { text: 'Install', link: '/install' },
          { text: 'Features', link: '/features' },
          { text: 'API', link: '/api' },
          { text: 'Operations', link: '/operations' },
          {
            text: `v${version}`,
            link: releaseUrl
          }
        ],
        sidebar: [
          {
            text: 'Get started',
            items: [
              { text: 'Installation', link: '/install' },
              { text: 'Configuration examples', link: '/use-cases' },
              { text: 'Features and limits', link: '/features' }
            ]
          },
          {
            text: 'Operate',
            items: [
              { text: 'Operations', link: '/operations' },
              { text: 'Active Directory', link: '/active-directory' },
              { text: 'Backup and restore', link: '/backup-restore' },
              { text: 'TLS certificates', link: '/certmate-integration' }
            ]
          },
          {
            text: 'Reference',
            items: [
              { text: 'Management API', link: '/api' },
              { text: 'Record types', link: '/RECORD_TYPE_SUPPORT' },
              { text: 'RFC conformance', link: '/RFC_COMPLIANCE' }
            ]
          },
          {
            text: 'Project',
            items: [
              { text: 'Benchmarks', link: '/benchmarks' },
              { text: 'Changelog', link: `${repoUrl}/blob/main/CHANGELOG.md` },
              { text: 'Security policy', link: `${repoUrl}/blob/main/SECURITY.md` }
            ]
          }
        ],
        editLink: {
          pattern: 'https://github.com/fabriziosalmi/secure-dns-manager/edit/main/docs/:path',
          text: 'Edit this page on GitHub'
        },
        notFound: {
          title: 'Page not found',
          quote: 'This page does not exist. It may have been renamed or removed.',
          linkText: 'Back to the documentation'
        },
        footer: {
          message:
            'MIT License. Derived from the MIT-licensed <a href="https://github.com/ZerosAndOnesLLC/rDNS">rDNS</a> project.',
          copyright: 'Copyright 2026 Fabrizio Salmi'
        }
      }
    },
    it: {
      label: 'Italiano',
      lang: 'it-IT',
      link: '/it/',
      description: descriptionIt,
      themeConfig: {
        langMenuLabel: 'Cambia lingua',
        returnToTopLabel: 'Torna in cima',
        sidebarMenuLabel: 'Menu',
        darkModeSwitchLabel: 'Aspetto',
        lightModeSwitchTitle: 'Passa al tema chiaro',
        darkModeSwitchTitle: 'Passa al tema scuro',
        outline: {
          label: 'In questa pagina'
        },
        docFooter: {
          prev: 'Pagina precedente',
          next: 'Pagina successiva'
        },
        lastUpdated: {
          text: 'Ultimo aggiornamento'
        },
        nav: [
          { text: 'Installazione', link: '/it/install' },
          { text: 'Funzionalità', link: '/it/features' },
          { text: 'API', link: '/it/api' },
          { text: 'Operazioni', link: '/it/operations' },
          {
            text: `v${version}`,
            link: releaseUrl
          }
        ],
        sidebar: [
          {
            text: 'Inizia',
            items: [
              { text: 'Installazione', link: '/it/install' },
              { text: 'Esempi di configurazione', link: '/it/use-cases' },
              { text: 'Funzionalità e limiti', link: '/it/features' }
            ]
          },
          {
            text: 'Gestione',
            items: [
              { text: 'Operazioni', link: '/it/operations' },
              { text: 'Active Directory', link: '/it/active-directory' },
              { text: 'Backup e ripristino', link: '/it/backup-restore' },
              { text: 'Certificati TLS', link: '/it/certmate-integration' }
            ]
          },
          {
            text: 'Riferimenti',
            items: [
              { text: 'API di gestione', link: '/it/api' },
              { text: 'Tipi di record', link: '/it/RECORD_TYPE_SUPPORT' },
              { text: 'Conformità RFC', link: '/it/RFC_COMPLIANCE' }
            ]
          },
          {
            text: 'Progetto',
            items: [
              { text: 'Benchmark', link: '/it/benchmarks' },
              { text: 'Changelog', link: `${repoUrl}/blob/main/CHANGELOG.md` },
              { text: 'Sicurezza', link: `${repoUrl}/blob/main/SECURITY.md` }
            ]
          }
        ],
        editLink: {
          pattern: 'https://github.com/fabriziosalmi/secure-dns-manager/edit/main/docs/:path',
          text: 'Modifica questa pagina su GitHub'
        },
        notFound: {
          title: 'Pagina non trovata',
          quote: 'Questa pagina non esiste. Potrebbe essere stata rinominata o rimossa.',
          linkText: 'Torna alla documentazione'
        },
        footer: {
          message:
            'Licenza MIT. Derivato dal progetto <a href="https://github.com/ZerosAndOnesLLC/rDNS">rDNS</a> con licenza MIT.',
          copyright: 'Copyright 2026 Fabrizio Salmi'
        }
      }
    }
  },
  themeConfig: {
    logo: '/logo.svg',
    siteTitle: 'Secure DNS Manager',
    version,
    releaseUrl,
    socialLinks: [
      { icon: 'github', link: repoUrl }
    ],
    search: {
      provider: 'local',
      options: {
        locales: {
          it: {
            translations: {
              button: {
                buttonText: 'Cerca',
                buttonAriaLabel: 'Cerca nella documentazione'
              },
              modal: {
                noResultsText: 'Nessun risultato trovato per',
                resetButtonTitle: 'Azzera ricerca',
                displayDetails: 'Mostra anteprima dettagliata',
                backButtonTitle: 'Chiudi ricerca',
                footer: {
                  selectText: 'per selezionare',
                  navigateText: 'per navigare',
                  closeText: 'per chiudere'
                }
              }
            }
          }
        }
      }
    }
  }
})
