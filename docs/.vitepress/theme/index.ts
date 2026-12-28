// Fonts are self-hosted in custom.css; the default theme's bundled Inter would load a second copy.
import DefaultTheme from 'vitepress/theme-without-fonts'
import type { Theme } from 'vitepress'
import HomeLanding from './HomeLanding.vue'
import './custom.css'

export default {
  extends: DefaultTheme,
  enhanceApp({ app, router }) {
    app.component('HomeLanding', HomeLanding)
    if (typeof window !== 'undefined') {
      const storageKey = 'rdns-docs-lang'
      const base = '/secure-dns-manager/'
      const saveLangFromPath = (path: string) => {
        try {
          if (!path.startsWith(base)) return
          const rel = path.slice(base.length)
          if (rel === 'it' || rel.startsWith('it/')) {
            window.localStorage.setItem(storageKey, 'it')
          } else {
            window.localStorage.setItem(storageKey, 'en')
          }
        } catch {
          // ignore storage errors
        }
      }
      router.onAfterRouteChange = (to) => {
        saveLangFromPath(to)
      }
    }
  }
} satisfies Theme
