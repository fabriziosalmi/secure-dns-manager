import { readFileSync } from 'node:fs'
import { defineConfig, type Plugin } from 'vitest/config'
import react from '@vitejs/plugin-react'

// Adapted components and bundled fonts must ship with their notices (UI-009).
function shipLicenseNotices(): Plugin {
  return {
    name: 'ship-license-notices',
    apply: 'build',
    generateBundle() {
      for (const fileName of ['THIRD_PARTY_NOTICES.md', 'LICENSE-SECURE-PROXY-MANAGER']) {
        this.emitFile({ type: 'asset', fileName, source: readFileSync(new URL(fileName, import.meta.url)) })
      }
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), shipLicenseNotices()],
  server: {
    proxy: {
      '/api': {
        target: 'http://127.0.0.1:8080', // rDNS management API
        changeOrigin: true,
      }
    }
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          if (id.includes('node_modules/react-router')) return 'vendor-router';
          if (id.includes('node_modules/react-dom')) return 'vendor-react';
          if (id.includes('node_modules/react')) return 'vendor-react';
          if (id.includes('node_modules/@tanstack/react-query')) return 'vendor-query';
        },
      },
    },
  },
  test: {
    globals: true,
    environment: 'jsdom',
    setupFiles: './src/test/setup.ts',
    css: true,
    include: ['src/**/*.test.{ts,tsx,mjs}'],
  }
})
