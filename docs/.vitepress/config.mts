import { defineConfig } from 'vitepress'

export default defineConfig({
  title: 'Secure DNS Manager',
  description: 'Enterprise authoritative and recursive DNS platform in Rust (built on rDNS) with PostgreSQL, REST API, CLI, MCP, and React UI.',
  base: '/secure-dns-manager/',
  cleanUrls: true,
  ignoreDeadLinks: false,
  sitemap: {
    hostname: 'https://fabriziosalmi.github.io/secure-dns-manager/'
  },
  head: [
    ['link', { rel: 'icon', type: 'image/svg+xml', href: '/secure-dns-manager/favicon.svg' }]
  ],
  themeConfig: {
    logo: '/logo.svg',
    siteTitle: 'Secure DNS Manager',
    search: {
      provider: 'local'
    },
    nav: [
      { text: 'Guide', link: '/install' },
      { text: 'Features', link: '/features' },
      { text: 'API', link: '/api' },
      { text: 'Operations', link: '/operations' },
      { text: 'Benchmarks', link: '/benchmarks' }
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
          { text: 'Roadmap', link: '/ROADMAP' }
        ]
      }
    ],
    socialLinks: [
      { icon: 'github', link: 'https://github.com/fabriziosalmi/secure-dns-manager' }
    ],
    footer: {
      message: 'Released under the MIT License.',
      copyright: 'Secure DNS Manager (built on rDNS)'
    }
  }
})
