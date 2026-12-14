import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import { TableDensityProvider } from '../components/TableDensityProvider';
import type { DnsRecord, Zone } from '../lib/api';
import { setToken } from '../lib/session';
import { ZoneDetail } from '../pages/ZoneDetail';
import { Zones } from '../pages/Zones';
import { I18nProvider, MESSAGE_KEYS, messageFor, RETIRED_STATE_WORDS, STATE_MESSAGES, STATE_WORDS, type Locale } from './I18nProvider';

/*
 * UX-14: one state vocabulary. The zones list, the zone header, the activation
 * checklist and every status badge or icon name a zone or record state with
 * the words of STATE_WORDS only, in both locales; the words it replaced
 * (Disabled, Off, Enable/Disable) appear nowhere.
 */

const LOCALES: Locale[] = ['en', 'it'];
const zone = (name: string, active: boolean, id: number): Zone => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: 1,
  soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active, revision: 1, etag: `"zone-${id}-revision-1"`,
});
const ZONES = [zone('on.test.', true, 1), zone('off.test.', false, 2)];
const records = (zoneName: string, zoneId: number): DnsRecord[] => [
  { id: zoneId * 10, zone_id: zoneId, name: zoneName, rtype: 'NS', rclass: 'IN', ttl: 3600, rdata: 'ns1.example.net.', active: true },
  { id: zoneId * 10 + 1, zone_id: zoneId, name: `old.${zoneName}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.1', active: false },
];

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

const words = (locale: Locale) => ({
  zone: [messageFor(locale, STATE_WORDS.zoneActive), messageFor(locale, STATE_WORDS.zoneInactive)],
  record: [messageFor(locale, STATE_WORDS.recordActive), messageFor(locale, STATE_WORDS.recordInactive)],
});

describe('one zone and record state vocabulary in both locales', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  async function render(locale: Locale, path: string) {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    setToken('test-token');
    localStorage.setItem('rdns_locale', locale);
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(input.toString(), 'http://localhost');
      const found = ZONES.find(item => url.pathname.startsWith(`/api/v1/zones/${item.name.replace(/\.$/, '')}`));
      const data = url.pathname === '/api/v1/zones' ? { items: ZONES, next_cursor: null }
        : found && url.pathname.endsWith('/records') ? { items: records(found.name, found.id), next_cursor: null }
          : found ?? { error: 'not found' };
      return new Response(JSON.stringify(data), { status: found || url.pathname === '/api/v1/zones' ? 200 : 404, headers: { 'Content-Type': 'application/json' } });
    }));
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, null, createElement(TableDensityProvider, null,
        createElement(MemoryRouter, { initialEntries: [path] }, createElement(Routes, null,
          createElement(Route, { path: '/', element: createElement(Zones) }),
          createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) }),
        )),
      )),
    )));
  }

  // The state is written out next to its icon (UX-25): the visible text is what is checked.
  const statusIcons = () => [...container!.querySelectorAll('tbody [data-state-label]')].map(label => label.textContent ?? '');
  const options = (id: string) => [...container!.querySelectorAll<HTMLOptionElement>(`#${id} option`)].filter(option => option.value !== '').map(option => option.textContent ?? '');

  for (const locale of LOCALES) {
    it(`${locale}: the message catalogue uses the vocabulary and none of the retired words`, () => {
      const { zone: [active, inactive], record: [recordActive, recordInactive] } = words(locale);
      expect(new Set([active, inactive]).size).toBe(2);
      expect(new Set([recordActive, recordInactive]).size).toBe(2);
      for (const [key, word] of Object.entries(STATE_MESSAGES)) {
        expect(messageFor(locale, key as keyof typeof STATE_MESSAGES)).toMatch(new RegExp(`^${messageFor(locale, STATE_WORDS[word])}\\b`));
      }
      const retired = MESSAGE_KEYS.map(key => [key, messageFor(locale, key)] as const).filter(([, text]) => RETIRED_STATE_WORDS[locale].test(text));
      expect(retired).toEqual([]);
    });

    it(`${locale}: the zones list, zone header, checklist and status badges use only the vocabulary`, async () => {
      const { zone: zoneWords, record: recordWords } = words(locale);
      const retired = RETIRED_STATE_WORDS[locale];

      await render(locale, '/');
      await waitFor(() => statusIcons().length === 2, 'the zones list');
      expect(statusIcons()).toEqual([zoneWords[0], zoneWords[1]]);
      expect(options('zone-status-filter')).toEqual(zoneWords);
      expect(container!.textContent).not.toMatch(retired);

      await render(locale, '/zones/on.test.');
      await waitFor(() => statusIcons().length === 2 && Boolean(container!.querySelector('[data-zone-state]')), 'the active zone');
      expect(container!.querySelector('[data-zone-state]')?.textContent).toBe(zoneWords[0]);
      expect(statusIcons()).toEqual([recordWords[0], recordWords[1]]);
      expect(options('record-status-filter')).toEqual(recordWords);
      expect(container!.querySelector('header')?.textContent).toContain(messageFor(locale, 'deactivateZone'));
      expect(container!.textContent).not.toMatch(retired);

      await render(locale, '/zones/off.test.');
      await waitFor(() => statusIcons().length === 2 && Boolean(container!.querySelector('[data-onboarding-state]')), 'the inactive zone');
      expect(container!.querySelector('[data-zone-state]')?.textContent).toBe(zoneWords[1]);
      expect(container!.querySelector('[data-onboarding-state]')?.textContent?.startsWith(`${zoneWords[1]}:`)).toBe(true);
      // One activation control on the page: the checklist's; the header has none.
      const header = container!.querySelector('header')!;
      expect(header.textContent).not.toContain(messageFor(locale, 'deactivateZone'));
      expect(header.textContent).not.toContain(messageFor(locale, 'activateZone'));
      expect([...container!.querySelectorAll('button')].filter(button => button.textContent?.trim() === messageFor(locale, 'activateZone'))).toHaveLength(1);
      expect(container!.textContent).not.toMatch(retired);
    });
  }
});
