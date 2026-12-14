import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider, type Locale } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { ZoneDetail } from './ZoneDetail';
import { Zones } from './Zones';

/*
 * UX-25: an inactive zone or record is distinct in text and style, not by an
 * icon alone. UX-26: record form placeholders read as examples, never as
 * values. UX-27: the class is stated as fixed text, and the record table has
 * no class column or filter.
 */
const zone = (name: string, id: number, active: boolean): Zone => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: 1, soa_refresh: 3600, soa_retry: 900,
  soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active, revision: 1, etag: `"zone-${id}-revision-1"`,
});
const ZONES = [zone('on.test.', 1, true), zone('2.0.192.in-addr.arpa.', 2, false)];
const RECORDS: DnsRecord[] = [
  { id: 1, zone_id: 1, name: 'on.test.', rtype: 'NS', rclass: 'IN', ttl: 3600, rdata: 'ns1.example.net.', active: true },
  { id: 2, zone_id: 1, name: 'legacy.on.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.1', active: false },
];

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

describe('table and form polish', () => {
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

  async function render(path: string, locale: Locale = 'en') {
    setToken('test-token');
    localStorage.setItem('rdns_locale', locale);
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(input.toString(), 'http://localhost');
      const data = url.pathname === '/api/v1/zones' ? { items: ZONES, next_cursor: null }
        : url.pathname === '/api/v1/zones/on.test/records' ? { items: RECORDS, next_cursor: null }
          : url.pathname === '/api/v1/zones/on.test' ? ZONES[0] : { error: 'not found' };
      return new Response(JSON.stringify(data), { status: 'error' in data ? 404 : 200, headers: { 'Content-Type': 'application/json' } });
    }));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: new QueryClient({ defaultOptions: { queries: { retry: false } } }) },
      createElement(I18nProvider, null, createElement(TableDensityProvider, null,
        createElement(MemoryRouter, { initialEntries: [path] }, createElement(Routes, null,
          createElement(Route, { path: '/', element: createElement(Zones) }),
          createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) }),
        )),
      )),
    )));
  }
  const dialog = () => document.body.querySelector<HTMLElement>('[role="dialog"]');

  it('UX-25: an inactive zone row and an inactive record row are muted and say Inactive in text; active ones say Active', async () => {
    await render('/');
    await waitFor(() => container!.querySelectorAll('tr[data-zone-name]').length === 2, 'the zones');
    const zoneRow = (name: string) => container!.querySelector<HTMLTableRowElement>(`tr[data-zone-name="${name}"]`)!;
    expect(zoneRow('on.test.').hasAttribute('data-inactive')).toBe(false);
    expect(zoneRow('on.test.').querySelector('[data-state-label]')?.textContent).toBe('Active');
    expect(zoneRow('2.0.192.in-addr.arpa.').hasAttribute('data-inactive')).toBe(true);
    expect(zoneRow('2.0.192.in-addr.arpa.').className).toContain('text-ink-muted');
    expect(zoneRow('2.0.192.in-addr.arpa.').querySelector('[data-state-label]')?.textContent).toBe('Inactive');
    // UX-05: a zone name may wrap only after a dot; its text is still the name.
    const name = zoneRow('2.0.192.in-addr.arpa.').querySelector('th a')!;
    expect(name.textContent).toBe('2.0.192.in-addr.arpa.');
    expect(name.querySelectorAll('wbr')).toHaveLength(5);
    expect(name.className + name.parentElement!.className).not.toContain('break-all');

    await render('/zones/on.test.');
    await waitFor(() => container!.querySelectorAll('tr[data-record-id]').length === 2, 'the records');
    const recordRow = (id: number) => container!.querySelector<HTMLTableRowElement>(`tr[data-record-id="${id}"]`)!;
    expect(recordRow(1).hasAttribute('data-inactive')).toBe(false);
    expect(recordRow(1).querySelector('[data-state-label]')?.textContent).toBe('Active');
    expect(recordRow(2).hasAttribute('data-inactive')).toBe(true);
    expect(recordRow(2).className).toContain('text-ink-muted');
    expect(recordRow(2).querySelector('[data-state-label]')?.textContent).toBe('Inactive');
  });

  it('UX-27: the record table has no class column or filter, and the record form states the class as fixed text', async () => {
    await render('/zones/on.test.');
    await waitFor(() => container!.querySelectorAll('tr[data-record-id]').length === 2, 'the records');
    const headers = [...container!.querySelectorAll('table[data-records-table] thead th')].map(th => th.textContent?.trim());
    expect(headers).toEqual(['Name', 'Type', 'TTL', 'Value', 'Status', 'Actions']);
    expect(container!.querySelector('#record-class-filter')).toBeNull();
    expect([...container!.querySelectorAll('select')].map(select => select.id)).toEqual(['record-type-filter', 'record-status-filter']);

    await act(async () => { [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.trim() === 'New record')!.click(); });
    await waitFor(() => Boolean(dialog()), 'the record dialog');
    expect(dialog()!.querySelectorAll('select')).toHaveLength(0);
    expect(dialog()!.querySelector('[data-record-class]')?.textContent).toBe('IN');
    expect(dialog()!.querySelector('[data-record-class]')?.closest('dl')?.querySelector('dt')?.textContent).toBe('Class');
    expect(dialog()!.textContent).toContain('Managed zones use the IN class.');
  });

  for (const [locale, prefix] of [['en', 'e.g.'], ['it', 'es.']] as const) {
    it(`UX-26 (${locale}): SRV placeholders read as examples (${prefix} 10, 5, 5060), never as filled values`, async () => {
      await render('/zones/on.test.', locale);
      await waitFor(() => container!.querySelectorAll('tr[data-record-id]').length === 2, 'the records');
      const newRecord = locale === 'en' ? 'New record' : 'Nuovo record';
      await act(async () => { [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.trim() === newRecord)!.click(); });
      await waitFor(() => Boolean(dialog()), 'the record dialog');
      const type = dialog()!.querySelector<HTMLInputElement>('input[list="rdns-record-types"]')!;
      await act(async () => {
        Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(type, 'SRV');
        type.dispatchEvent(new Event('input', { bubbles: true }));
      });
      const placeholder = (key: string) => dialog()!.querySelector<HTMLInputElement>(`#record-rdata-${key}`)!;
      expect(['priority', 'weight', 'port', 'target'].map(key => placeholder(key).placeholder)).toEqual([`${prefix} 10`, `${prefix} 5`, `${prefix} 5060`, `${prefix} sip.example.com.`]);
      expect(['priority', 'weight', 'port'].map(key => placeholder(key).value)).toEqual(['', '', '']);
      expect(type.placeholder.startsWith(`${prefix} `)).toBe(true);
    });
  }
});
