import { defineConfig } from 'vitepress'

const siteUrl = 'https://fabriziosalmi.github.io/secure-dns-manager/'
const ogImage = `${siteUrl}og-card.svg`
const description =
  'Enterprise authoritative and recursive DNS platform in Rust (built on rDNS) with a PostgreSQL control plane, REST/CLI/MCP/React UI parity, hash-chained audit logging, and SLSA-attested releases.'

const softwareLdJson = JSON.stringify({
  '@context': 'https://schema.org',
  '@type': 'SoftwareApplication',
  name: 'Secure DNS Manager',
  applicationCategory: 'NetworkApplication',
  operatingSystem: 'Linux, FreeBSD, macOS, Kubernetes',
  softwareVersion: '2.7.3',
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
    ['meta', { property: 'og:title', content: 'Secure DNS Manager | Enterprise Rust DNS Platform' }],
    ['meta', { property: 'og:description', content: description }],
    ['meta', { property: 'og:image', content: ogImage }],
    ['meta', { name: 'twitter:card', content: 'summary_large_image' }],
    ['meta', { name: 'twitter:title', content: 'Secure DNS Manager | Enterprise Rust DNS Platform' }],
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
      { text: 'Benchmarks', link: '/benchmarks' },
      {
        text: 'v2.7.3',
        link: 'https://github.com/fabriziosalmi/secure-dns-manager/releases/tag/v2.7.3'
      }
    ],
    sidebar: [
      {
        text: 'Getting Started',
        items: [
          { text: 'Installation', link: '/install' },
          { text: 'Features & Limits', link: '/features' },
          { text: 'Use Cases', link: '/use-cases' },
          { text: 'Comparison', link: '/compare' }
        ]
      },
      {
        text: 'Operations & Performance',
        items: [
          { text: 'Operations Guide', link: '/operations' },
          { text: 'CertMate Integration', link: '/certmate-integration' },
          { text: 'Backup & Restore', link: '/backup-restore' },
          { text: 'Benchmarks', link: '/benchmarks' }
        ]
      },
      {
        text: 'Reference & Compliance',
        items: [
          { text: 'Management API (v1)', link: '/api' },
          { text: 'Record Type Support', link: '/RECORD_TYPE_SUPPORT' },
          { text: 'RFC Compliance', link: '/RFC_COMPLIANCE' },
          { text: 'DNSSEC Reconciliation', link: '/DNSSEC_REQUIREMENT_RECONCILIATION' },
          { text: 'Release Evidence', link: '/RELEASE_EVIDENCE' },
          { text: 'VAL-001 Walkthrough', link: '/val-001-walkthrough' },
          { text: 'Roadmap', link: '/ROADMAP' }
        ]
      }
    ],
    editLink: {
      pattern: 'https://github.com/fabriziosalmi/secure-dns-manager/edit/main/docs/:path',
      text: 'Edit this page on GitHub'
    },
    socialLinks: [
      { icon: 'github', link: 'https://github.com/fabriziosalmi/secure-dns-manager' }
    ],
    footer: {
      message: 'Released under the MIT License. Built on the rDNS Rust engine.',
      copyright: 'Secure DNS Manager by Fabrizio Salmi'
    }
  }
})
