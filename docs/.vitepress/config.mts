import { readFileSync } from 'node:fs'
import { defineConfig } from 'vitepress'

// The released version is the [package] version in Cargo.toml; nothing on the
// site repeats it by hand.
const cargoToml = readFileSync(new URL('../../Cargo.toml', import.meta.url), 'utf8')
const version = /^\[package\][^[]*?^version\s*=\s*"([^"]+)"/ms.exec(cargoToml)?.[1]
if (!version) throw new Error('docs: no [package] version in Cargo.toml')
const releaseUrl = `https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v${version}`
const repoUrl = 'https://github.com/fabriziosalmi/secure-dns-manager'

const siteUrl = 'https://fabriziosalmi.github.io/secure-dns-manager/'
const ogImage = `${siteUrl}og-card.svg`
const description =
  'Authoritative and recursive DNS server in Rust, managed through one REST API, with a CLI, an MCP adapter, a web UI and a hash-chained audit log.'

const softwareLdJson = JSON.stringify({
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'Secure DNS Manager',
  applicationCategory: 'NetworkApplication',
  operatingSystem: 'Linux, FreeBSD, macOS, Kubernetes',
  softwareVersion: version,
  license: 'https://opensource.org/licenses/MIT',
  url: siteUrl,
  codeRepository: 'https://github.com/fabriziosalmi/secure-dns-manager',
  description,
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

export default defineConfig({
  title: 'Secure DNS Manager',
  description,
  lang: 'en-US',
  base: '/secure-dns-manager/',
  cleanUrls: true,
  ignoreDeadLinks: false,
  appearance: true,
  lastUpdated: true,
  sitemap: {
    hostname: siteUrl
  },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/secure-dns-manager/favicon.svg' }],
    [
      'link',
      {
        rel: 'preload',
        href: '/secure-dns-manager/fonts/inter-5.3.0/inter-latin-wght-normal.woff2',
        as: 'font',
        type: 'font/woff2',
        crossorigin: ''
      }
    ],
    [
      'link',
      {
        rel: 'preload',
        href: '/secure-dns-manager/fonts/jetbrains-mono-5.3.0/jetbrains-mono-latin-wght-normal.woff2',
        as: 'font',
        type: 'font/woff2',
        crossorigin: ''
      }
    ],
    ['meta', { name: 'theme-color', content: '#2563eb' }],
    ['meta', { property: 'og:type', content: 'website' }],
    ['meta', { property: 'og:site_name', content: 'Secure DNS Manager' }],
    ['meta', { property: 'og:title', content: 'Secure DNS Manager | Rust DNS server with one management API' }],
    ['meta', { property: 'og:description', content: description }],
    ['meta', { property: 'og:image', content: ogImage }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:title', content: 'Secure DNS Manager | Rust DNS server with one management API' }],
    ['meta', { name: 'twitter:description', content: description }],
    ['meta', { name: 'twitter:image', content: ogImage }],
    ['script', { type: 'application/ld+json' }, softwareLdJson]
  ],
  transformHead({ pageData }) {
    const cleanPath = pageData.relativePath
      .replace(/(?:^|\/)index\.md$/, '')
      .replace(/\.md$/, '')
    const canonical = cleanPath ? `${siteUrl}${cleanPath}` : siteUrl
    return [
      ['link', { rel: 'canonical', href: canonical }],
      ['meta', { property: 'og:url', content: canonical }]
    ]
  },
  themeConfig: {
    logo: '/logo.svg',
    siteTitle: 'Secure DNS Manager',
    search: {
      provider: 'local'
    },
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
    version,
    releaseUrl,
    editLink: {
      pattern: 'https://github.com/fabriziosalmi/secure-dns-manager/edit/main/docs/:path',
      text: 'Edit this page on GitHub'
    },
    socialLinks: [
      { icon: 'github', link: 'https://github.com/fabriziosalmi/secure-dns-manager' }
    ],
    footer: {
      message: 'Released under the MIT License. Derived from the rDNS project by ZerosAndOnesLLC.',
      copyright: 'Secure DNS Manager by Fabrizio Salmi'
    }
  }
})
