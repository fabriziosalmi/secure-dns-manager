import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { I18nProvider } from '../i18n/I18nProvider';
import type { ApiCapabilities } from '../lib/api';
import { CapabilitiesTable } from './CapabilitiesTable';

/*
 * UX-12 (UI-005): the capability enums read as words in both locales; the
 * transport names and the configured addresses stay as the server sent them,
 * and an enum value this UI does not know is shown as sent.
 */
const capabilities = (overrides: Partial<ApiCapabilities['transports']['udp']['listener']> = {}): ApiCapabilities => ({
  schema_version: 1, server_version: '1.0.0', api_schema_version: 'v1', mode: 'both',
  transports: {
    udp: { listener: { implementation: 'implemented', state: 'enabled', addresses: ['192.0.2.53:53'], ...overrides }, upstream: { implementation: 'partially_supported', state: 'disabled' } },
    doq: { listener: { implementation: 'unsupported', state: 'disabled' }, upstream: { implementation: 'unsupported', state: 'disabled' } },
  },
});

describe('capabilities table', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
  });

  async function render(locale: 'en' | 'it', value: ApiCapabilities) {
    localStorage.setItem('rdns_locale', locale);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(CapabilitiesTable, { capabilities: value }))));
  }
  const cells = (direction: string) => [...container!.querySelectorAll(`[data-direction="${direction}"]`)].map(cell => cell.textContent);

  for (const [locale, listener, upstream] of [
    ['en', ['In use (implemented) · 192.0.2.53:53', 'Not in use (not supported)'], ['Not in use (partially supported)', 'Not in use (not supported)']],
    ['it', ['In uso (implementato) · 192.0.2.53:53', 'Non in uso (non supportato)'], ['Non in uso (supportato in parte)', 'Non in uso (non supportato)']],
  ] as const) {
    it(`${locale}: states and implementations read as words, not raw enums`, async () => {
      await render(locale, capabilities());
      expect(cells('listener')).toEqual(listener);
      expect(cells('upstream')).toEqual(upstream);
      expect(container!.textContent).not.toMatch(/\b(enabled|disabled|partially_supported)\b/);
      expect([...container!.querySelectorAll('tbody th')].map(cell => cell.textContent)).toEqual(['udp', 'doq']);
    });
  }

  it('shows an enum value this UI does not know as the server sent it', async () => {
    await render('it', capabilities({ state: 'draining' as 'enabled', implementation: 'experimental' as 'implemented' }));
    expect(cells('listener')[0]).toBe('draining (experimental) · 192.0.2.53:53');
  });
});
