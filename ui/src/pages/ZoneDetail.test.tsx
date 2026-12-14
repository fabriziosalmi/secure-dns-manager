import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import toast from 'react-hot-toast';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { contractServer, zoneEtag } from '../test/contractServer';
import { ZoneDetail } from './ZoneDetail';

/** The cached first page of the unfiltered record listing, as the table stores it. */
const firstPage = (items: DnsRecord[]) => ({ pages: [{ items, next_cursor: null }], pageParams: [null] });

const zone: Zone = {
  id: 1,
  name: 'example.test.',
  soa_mname: 'ns1.example.test.',
  soa_rname: 'hostmaster.example.test.',
  soa_serial: 2026110301,
  soa_refresh: 3600,
  soa_retry: 900,
  soa_expire: 604800,
  soa_minimum: 300,
  soa_ttl: 3600,
  active: true,
  revision: 1,
  etag: zoneEtag(1, 1),
};

const records: DnsRecord[] = [{
  id: 10,
  zone_id: zone.id,
  name: 'www.example.test.',
  rtype: 'A',
  rclass: 'IN',
  ttl: 300,
  rdata: '192.0.2.10',
  active: true,
}];

const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { 'Content-Type': 'application/json' },
});

async function waitForText(element: HTMLElement, text: string) {
  for (let attempt = 0; attempt < 30; attempt += 1) {
    if (element.textContent?.includes(text)) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for UI text: ${text}`);
}

function tree(queryClient: QueryClient) {
  return createElement(QueryClientProvider, { client: queryClient },
    createElement(I18nProvider, null,
      createElement(TableDensityProvider, null,
        createElement(MemoryRouter, { initialEntries: ['/zones/example.test.'] },
          createElement(Routes, null, createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) })),
        ),
      ),
    ),
  );
}

describe('zone detail query recovery', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  it('keeps cached zone and record data visible through independent refresh failures and recovers each query', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    queryClient.setQueryData(['zone', zone.name], zone);
    queryClient.setQueryData(['records', zone.name, {}], firstPage(records));
    let zoneCalls = 0;
    let recordCalls = 0;
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const path = new URL(input.toString(), 'http://localhost').pathname;
      if (path === '/api/v1/zones/example.test') {
        zoneCalls += 1;
        return zoneCalls === 1 ? json({ error: 'zone refresh failed' }, 503) : json({ ...zone, soa_mname: 'ns2.example.test.', soa_serial: zone.soa_serial + 1 });
      }
      if (path === '/api/v1/zones/example.test/records') {
        recordCalls += 1;
        return recordCalls === 1 ? json({ error: 'record refresh failed' }, 503) : json({ items: [{ ...records[0], rdata: '198.51.100.2', ttl: 600 }], next_cursor: null });
      }
      throw new Error(`Unexpected request: ${path}`);
    }));

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(tree(queryClient!)));
    await act(async () => { await waitForText(container!, 'zone refresh failed'); });
    await act(async () => { await waitForText(container!, 'record refresh failed'); });

    expect(container.textContent).toContain('ns1.example.test.');
    expect(container.textContent).toContain('192.0.2.10');
    expect(zoneCalls).toBe(1);
    expect(recordCalls).toBe(1);

    const zoneAlert = [...container.querySelectorAll<HTMLElement>('[role="alert"]')].find(alert => alert.textContent?.includes('zone refresh failed'));
    expect(zoneAlert?.querySelector('button')?.textContent).toContain('Try again');
    await act(async () => { zoneAlert?.querySelector('button')?.click(); });
    await act(async () => { await waitForText(container!, 'ns2.example.test.'); });
    expect(container.textContent).toContain('record refresh failed');
    expect(container.textContent).toContain('192.0.2.10');

    const recordAlert = [...container.querySelectorAll<HTMLElement>('[role="alert"]')].find(alert => alert.textContent?.includes('record refresh failed'));
    expect(recordAlert?.querySelector('button')?.textContent).toContain('Try again');
    await act(async () => { recordAlert?.querySelector('button')?.click(); });
    await act(async () => { await waitForText(container!, '198.51.100.2'); });

    expect(zoneCalls).toBe(2);
    expect(recordCalls).toBe(2);
    expect(container.textContent).toContain('ns2.example.test.');
    expect(container.textContent).toContain('198.51.100.2');
    expect(container.textContent).not.toContain('zone refresh failed');
    expect(container.textContent).not.toContain('record refresh failed');
  });

  it('sends only the record write contract fields when saving an edited record', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    queryClient.setQueryData(['zone', zone.name], zone);
    queryClient.setQueryData(['records', zone.name, {}], firstPage(records));
    const server = contractServer({ zones: [zone], records }).install();

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(tree(queryClient!)));
    await act(async () => { await waitForText(container!, '192.0.2.10'); });
    const edit = [...container.querySelectorAll<HTMLButtonElement>('button')].find(button => button.getAttribute('aria-label')?.startsWith('Edit'));
    await act(async () => { edit?.click(); });
    await act(async () => { await waitForText(document.body, 'Save record'); });
    const save = [...document.body.querySelectorAll<HTMLButtonElement>('button[type="submit"]')].find(button => button.textContent === 'Save record');
    await act(async () => { save?.click(); });
    for (let attempt = 0; attempt < 30 && server.writes().length === 0; attempt += 1) {
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }

    expect(server.writes()).toHaveLength(1);
    expect(server.writes()[0]).toMatchObject({ method: 'PUT', ifMatch: zoneEtag(1, 1) });
    expect(Object.keys(server.writes()[0].body as object).sort()).toEqual(['active', 'name', 'rclass', 'rdata', 'rtype', 'ttl']);
  });

  it('recovers from an initial zone-query failure without cached metadata', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    let zoneCalls = 0;
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const path = new URL(input.toString(), 'http://localhost').pathname;
      if (path === '/api/v1/zones/example.test') {
        zoneCalls += 1;
        return zoneCalls === 1 ? json({ error: 'initial zone load failed' }, 503) : json(zone);
      }
      if (path === '/api/v1/zones/example.test/records') return json({ items: [], next_cursor: null });
      throw new Error(`Unexpected request: ${path}`);
    }));

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(tree(queryClient!)));
    await act(async () => { await waitForText(container!, 'initial zone load failed'); });
    expect(container.querySelector('[role="alert"]')?.textContent).toContain('Try again');

    await act(async () => { container?.querySelector<HTMLButtonElement>('[role="alert"] button')?.click(); });
    await act(async () => { await waitForText(container!, 'ns1.example.test.'); });
    expect(zoneCalls).toBe(2);
    expect(container.textContent).not.toContain('initial zone load failed');
  });

  it('exports the loaded zone as a portable JSON snapshot, including inactive records', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    queryClient.setQueryData(['zone', zone.name], zone);
    queryClient.setQueryData(['records', zone.name, {}], firstPage([records[0], { ...records[0], id: 11, name: 'old.example.test.', active: false }]));
    const exportDocument = {
      format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-03T12:00:00.000000Z',
      zone: { name: zone.name, active: zone.active, soa: { mname: zone.soa_mname, rname: zone.soa_rname, serial: zone.soa_serial, refresh: zone.soa_refresh, retry: zone.soa_retry, expire: zone.soa_expire, minimum: zone.soa_minimum, ttl: zone.soa_ttl } },
      records: [
        { name: 'old.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: false },
        { name: 'www.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true },
      ],
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      const path = input.toString();
      if (path === '/api/v1/zones/example.test/export') return json(exportDocument);
      throw new Error(`Unexpected request: ${path}`);
    });
    vi.stubGlobal('fetch', fetchMock);
    const createObjectURL = vi.fn((blob: Blob) => {
      expect(blob).toBeInstanceOf(Blob);
      return 'blob:zone-export';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const successToast = vi.spyOn(toast, 'success').mockImplementation(() => 'toast-id');

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(tree(queryClient!)));

    const exportButton = [...container.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Export zone'));
    expect(exportButton).toBeDefined();
    expect(exportButton).toBeEnabled();
    expect(exportButton?.title).toContain('1 MiB');
    await act(async () => {
      exportButton?.click();
      for (let attempt = 0; attempt < 30 && successToast.mock.calls.length === 0; attempt += 1) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    });

    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0][0]).toBe('/api/v1/zones/example.test/export');
    expect(createObjectURL).toHaveBeenCalledTimes(1);
    const blob = createObjectURL.mock.calls[0][0] as Blob;
    expect(blob.type).toBe('application/json;charset=utf-8');
    const exported = JSON.parse(await blob.text()) as { format: string; version: number; records: Array<{ active: boolean; name: string }> };
    expect(exported.format).toBe('secure-dns-manager.zone-export');
    expect(exported.version).toBe(1);
    expect(exported.records).toEqual(exportDocument.records);
    expect(successToast).toHaveBeenCalledWith('Export ready · 2 records included.');
    expect(container.textContent).not.toContain('zone_id');
  });

  it('explains the server export size limit', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    queryClient.setQueryData(['zone', zone.name], zone);
    queryClient.setQueryData(['records', zone.name, {}], firstPage(records));
    vi.stubGlobal('fetch', vi.fn(async () => json({ error: 'zone export exceeds the limit' }, 413)));
    const errorToast = vi.spyOn(toast, 'error').mockImplementation(() => 'toast-id');

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(tree(queryClient!)));
    const exportButton = [...container.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Export zone'));
    await act(async () => {
      exportButton?.click();
      for (let attempt = 0; attempt < 30 && errorToast.mock.calls.length === 0; attempt += 1) {
        await new Promise(resolve => setTimeout(resolve, 10));
      }
    });
    expect(errorToast).toHaveBeenCalledWith('This zone exceeds the 1 MiB export limit.');
  });
});
