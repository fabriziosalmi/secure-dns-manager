import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { api } from '../lib/api';
import { setToken } from '../lib/session';
import { contractServer, zoneEtag } from '../test/contractServer';
import { Zones } from './Zones';

const zone = (name: string, id: number) => ({
  id,
  name,
  soa_mname: `ns1.${name}`,
  soa_rname: `hostmaster.${name}`,
  soa_serial: id,
  soa_refresh: 3600,
  soa_retry: 900,
  soa_expire: 604800,
  soa_minimum: 300,
  soa_ttl: 3600,
  active: true,
  revision: 1,
  etag: `zone-${id}`,
});

async function waitForText(element: HTMLElement, text: string) {
  for (let attempt = 0; attempt < 20; attempt += 1) {
    if (element.textContent?.includes(text)) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for UI text: ${text}`);
}

describe('zone query recovery', () => {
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
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  it('keeps cached zones visible after refresh failure and offers recovery', async () => {
    setToken('test-token');
    const responses = [
      new Response(JSON.stringify({ items: [zone('first.example.', 1)], next_cursor: null }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
      new Response(JSON.stringify({ error: 'temporary API failure' }), { status: 503, headers: { 'Content-Type': 'application/json' } }),
      new Response(JSON.stringify({ items: [zone('second.example.', 2)], next_cursor: null }), { status: 200, headers: { 'Content-Type': 'application/json' } }),
    ];
    vi.stubGlobal('fetch', vi.fn(async () => {
      const response = responses.shift();
      if (!response) throw new Error('unexpected extra request');
      return response;
    }));
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);

    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
        createElement(I18nProvider, null,
          createElement(TableDensityProvider, null,
            createElement(MemoryRouter, null,
              createElement(Routes, null, createElement(Route, { path: '/', element: createElement(Zones) })),
            ),
          ),
        ),
      )));
    await act(async () => { await waitForText(container!, 'first.example.'); });
    expect(container.textContent).toContain('first.example.');

    await act(async () => { await queryClient?.invalidateQueries({ queryKey: ['zones'] }); });
    await act(async () => { await waitForText(container!, 'temporary API failure'); });
    expect(fetch).toHaveBeenCalledTimes(2);
    expect(container.textContent).toContain('first.example.');
    expect(container.textContent).toContain('temporary API failure');
    expect(container.querySelector('[role="alert"]')).not.toBeNull();

    const retry = [...container.querySelectorAll('button')].find(button => button.textContent?.trim() === 'Try again');
    expect(retry).toBeDefined();
    await act(async () => { retry?.click(); });
    await act(async () => { await waitForText(container!, 'second.example.'); });
    expect(container.textContent).toContain('second.example.');
    expect(container.textContent).not.toContain('temporary API failure');
  });
});

/*
 * A zone delete is pinned to the zone as the listing showed it when the
 * confirmation opened (MGMT-024), against a server that keeps the
 * precondition contract (test/contractServer).
 */
describe('zone delete', () => {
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
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  const confirmation = () => document.body.querySelector<HTMLElement>('[role="alertdialog"]');
  const buttonIn = (scope: ParentNode | null | undefined, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
  async function waitFor(check: () => boolean, label: string) {
    for (let attempt = 0; attempt < 60; attempt += 1) {
      if (check()) return;
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }
    throw new Error(`Timed out waiting for ${label}`);
  }

  it('is pinned to the zone the list showed, even after a read of that zone returned a newer ETag; after a 412 the confirmation is pinned to the zone as read again (UI-A-1)', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    const server = contractServer({ zones: [{ ...zone('first.example.', 1), etag: zoneEtag(1, 1) }] }).install();
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, null,
            createElement(Routes, null, createElement(Route, { path: '/', element: createElement(Zones) })),
          ),
        ),
      ),
    )));
    await waitFor(() => Boolean(container?.querySelector('button[aria-label="Delete first.example."]')), 'the zone list');
    await act(async () => { container!.querySelector<HTMLButtonElement>('button[aria-label="Delete first.example."]')!.click(); });
    await waitFor(() => Boolean(confirmation()), 'the delete confirmation');

    // Another writer changes the zone; a read of it (a palette search, another page) sees revision 2.
    server.changeElsewhere({ zone: { soa_refresh: 1800 } }, 'first.example.');
    await act(async () => { await api('/zones/first.example'); });
    await act(async () => { buttonIn(confirmation(), 'Delete')!.click(); });
    await waitFor(() => Boolean(confirmation()?.querySelector('[role="alert"]')), 'the refusal in the confirmation');

    expect(server.writes()).toHaveLength(1);
    expect(server.writes()[0]).toMatchObject({ method: 'DELETE', path: '/api/v1/zones/first.example', ifMatch: zoneEtag(1, 1), status: 412 });
    expect(confirmation()?.textContent).toContain('This zone changed after it was loaded');
    expect(server.zone('first.example.')).toMatchObject({ soa_refresh: 1800 });

    await act(async () => { buttonIn(confirmation(), 'Delete')!.click(); });
    await waitFor(() => !confirmation(), 'the confirmation to close after the delete');
    expect(server.writes()).toHaveLength(2);
    expect(server.writes()[1]).toMatchObject({ method: 'DELETE', ifMatch: zoneEtag(1, 2), status: 204 });
  });
});
