import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TableDensityProvider } from './TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import { ZoneDetail } from '../pages/ZoneDetail';
import { Zones } from '../pages/Zones';

/*
 * While the first page of a table loads, it shows placeholder rows (rustcd's
 * ux.js skeletons) with aria-busy and a polite status for screen readers;
 * the rows replace them, and so does the error when the read fails.
 */

const zone = (name: string, id: number) => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: id, soa_refresh: 3600, soa_retry: 900,
  soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: `"zone-${id}-revision-1"`,
});

async function settle(ms = 10) {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}`);
}

type Pending = { path: string; resolve: (response: Response) => void };

describe('table loading skeletons', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;
  let pending: Pending[] = [];

  afterEach(async () => {
    for (const request of pending) request.resolve(new Response('{}', { status: 503 }));
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    pending = [];
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  /** Renders `path`; every API request waits until the test answers it. */
  async function render(path: string, locale: 'en' | 'it' = 'en') {
    setToken('test-token');
    localStorage.setItem('rdns_locale', locale);
    vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL) => new Promise<Response>(resolve => {
      pending.push({ path: new URL(input.toString(), 'http://localhost').pathname, resolve });
    })));
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null, createElement(TableDensityProvider, null,
        createElement(MemoryRouter, { initialEntries: [path] }, createElement(Routes, null,
          createElement(Route, { path: '/', element: createElement(Zones) }),
          createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) }),
        )))))));
  }

  async function answer(path: string, status: number, body: unknown) {
    await waitFor(() => pending.some(request => request.path === path), `a request for ${path}`);
    const index = pending.findIndex(request => request.path === path);
    const [request] = pending.splice(index, 1);
    await act(async () => { request.resolve(new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })); });
    await settle();
  }

  const skeleton = () => container!.querySelector<HTMLElement>('[data-table-skeleton]');

  function expectSkeleton(columns: number, status: string) {
    const shown = skeleton();
    expect(shown).not.toBeNull();
    const rows = [...shown!.querySelectorAll('tr[data-skeleton-row]')];
    expect(rows).toHaveLength(4);
    for (const row of rows) expect(row.children).toHaveLength(columns);
    expect(shown!.querySelector('table')?.getAttribute('aria-hidden')).toBe('true');
    expect(shown!.querySelector('[aria-busy="true"]')).not.toBeNull();
    const live = shown!.querySelector('[role="status"]');
    expect(live?.getAttribute('aria-live')).toBe('polite');
    expect(live?.textContent).toBe(status);
    expect(live?.closest('[aria-hidden="true"], [aria-busy="true"]')).toBeNull();
    // No "Loading" line is shown: the status is for screen readers only.
    expect(live?.className).toContain('sr-only');
  }

  it('shows placeholder rows for the zones table while its first page loads, then the rows', async () => {
    await render('/');
    expectSkeleton(5, 'Loading zones…');
    expect(container!.querySelector('tr[data-zone-name]')).toBeNull();
    await answer('/api/v1/zones', 200, { items: [zone('first.example.', 1)], next_cursor: null });
    expect(skeleton()).toBeNull();
    expect(container!.querySelector('tr[data-zone-name="first.example."]')).not.toBeNull();
  });

  it('replaces the zones skeleton with the error when the read fails, never leaving it on screen', async () => {
    await render('/');
    expectSkeleton(5, 'Loading zones…');
    await answer('/api/v1/zones', 503, { error: 'database unavailable' });
    expect(skeleton()).toBeNull();
    expect(container!.querySelector('[role="alert"]')?.textContent).toContain('database unavailable');
    expect(container!.querySelector('[aria-busy="true"]')).toBeNull();
  });

  it('shows placeholder rows for the record table, and the error instead when the records cannot be read', async () => {
    await render('/zones/example.test.', 'it');
    await answer('/api/v1/zones/example.test', 200, zone('example.test.', 1));
    expectSkeleton(6, 'Caricamento record…');
    await answer('/api/v1/zones/example.test/records', 500, { error: 'records unavailable' });
    expect(skeleton()).toBeNull();
    expect(container!.querySelector('[role="alert"]')?.textContent).toContain('records unavailable');
  });
});
