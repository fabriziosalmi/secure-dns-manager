import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes, useLocation } from 'react-router';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { SEARCH_DEBOUNCE_MS } from '../hooks/useListFilters';
import { createQueryClient } from '../lib/queryClient';
import { setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { contractServer, zoneEtag, type ContractServer } from '../test/contractServer';
import { ZoneDetail } from './ZoneDetail';
import { Zones } from './Zones';

/*
 * The zone and record tables read pages from the server (UI-007, MGMT-023):
 * filters become query parameters, "Load more" follows next_cursor with the
 * same filters, and the rows are shown exactly as the server returned them.
 */

const zoneFixture = (name: string, id: number, overrides: Partial<Zone> = {}): Zone => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: 2026110600 + id, soa_refresh: 3600, soa_retry: 900,
  soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: zoneEtag(id, 1), ...overrides,
});
const ZONE = zoneFixture('example.test.', 1);
const recordFixture = (id: number, name: string, rtype = 'A', rdata = `192.0.2.${id}`, active = true): DnsRecord => ({ id, zone_id: 1, name, rtype, rclass: 'IN', ttl: 300, rdata, active });

type Call = { method: string; path: string; params: Record<string, string> };
type Reply = { data?: unknown; status?: number };
type Handler = (call: Call, body: unknown) => Reply;

const ZONE_PATH = '/api/v1/zones/example.test';
const LIST_PATH = `${ZONE_PATH}/records`;
const page = (items: unknown[], nextCursor: string | null = null): Reply => ({ data: { items, next_cursor: nextCursor } });

function LocationProbe() {
  const location = useLocation();
  return createElement('output', { 'data-location': `${location.pathname}${location.search}` });
}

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

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

function setSelect(select: HTMLSelectElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')!.set!.call(select, value);
  select.dispatchEvent(new Event('change', { bubbles: true }));
}

describe('server-side zone and record tables', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;
  let calls: Call[] = [];

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    calls = [];
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  /** `handler` answers reads; a page test that writes runs against a contract server (test/contractServer) instead. */
  async function render(handler: Handler | ContractServer, path: string, client?: QueryClient) {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = client ?? new QueryClient({ defaultOptions: { queries: { retry: false } } });
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = new URL(input.toString(), 'http://localhost');
      const call = { method: init?.method ?? 'GET', path: url.pathname, params: Object.fromEntries(url.searchParams) };
      calls.push(call);
      if (typeof handler !== 'function') return handler.fetch(input, init);
      const body = init?.body === undefined ? undefined : JSON.parse(String(init.body));
      const { data = {}, status = 200 } = handler(call, body);
      return new Response(status === 204 ? null : JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });
    }));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, { initialEntries: [path] },
            createElement(LocationProbe),
            createElement(Routes, null,
              createElement(Route, { path: '/', element: createElement(Zones) }),
              createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) }),
            ),
          ),
        ),
      ),
    )));
  }

  const location = () => container?.querySelector('output[data-location]')?.getAttribute('data-location');
  const listCalls = (path: string) => calls.filter(call => call.method === 'GET' && call.path === path);
  const lastList = (path: string) => listCalls(path).at(-1)?.params;
  const recordIds = () => [...(container?.querySelectorAll('tr[data-record-id]') ?? [])].map(row => Number(row.getAttribute('data-record-id')));
  const zoneNames = () => [...(container?.querySelectorAll('tr[data-zone-name]') ?? [])].map(row => row.getAttribute('data-zone-name'));
  const loadMore = (name = 'Load more records') => [...(container?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === name);
  const buttonIn = (scope: ParentNode | null | undefined, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
  const count = () => container?.querySelector('[data-list-count]')?.textContent;
  const search = (label: string) => container!.querySelector<HTMLInputElement>(`input[placeholder="${label}"]`)!;
  const select = (id: string) => container!.querySelector<HTMLSelectElement>(`#${id}`)!;
  async function typeSearch(input: HTMLInputElement, value: string) {
    await act(async () => { setInput(input, value); });
    await settle(SEARCH_DEBOUNCE_MS + 50);
  }

  /** A zone with records on two pages: ids 1-2 on page 1 and 3 on page 2, for any filter. */
  const twoPageRecords: Handler = call => {
    if (call.path === ZONE_PATH) return { data: ZONE };
    if (call.path === LIST_PATH && call.method === 'GET') {
      return call.params.cursor === 'c1'
        ? page([recordFixture(3, 'www.example.test.')])
        : page([recordFixture(1, 'a.example.test.'), recordFixture(2, 'b.example.test.')], 'c1');
    }
    throw new Error(`Unexpected request: ${call.method} ${call.path}`);
  };

  it('sends the zone search trimmed and the status filter as query parameters, keeps them in the URL, and clears both', async () => {
    await render(call => {
      if (call.path === '/api/v1/zones') return page([zoneFixture('example.com.', 1)]);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/');
    await waitFor(() => zoneNames().length === 1, 'the first zone page');
    expect(lastList('/api/v1/zones')).toEqual({ limit: '100' });

    await typeSearch(search('Search zones…'), '  Example.COM  ');
    await waitFor(() => lastList('/api/v1/zones')?.q !== undefined, 'the search request');
    expect(lastList('/api/v1/zones')).toEqual({ q: 'Example.COM', limit: '100' });
    expect(location()).toBe('/?q=Example.COM');

    await act(async () => { setSelect(select('zone-status-filter'), 'false'); });
    await waitFor(() => lastList('/api/v1/zones')?.active === 'false', 'the status request');
    expect(lastList('/api/v1/zones')).toEqual({ q: 'Example.COM', active: 'false', limit: '100' });
    expect(location()).toBe('/?q=Example.COM&active=false');

    await act(async () => { setSelect(select('zone-status-filter'), 'true'); });
    await waitFor(() => lastList('/api/v1/zones')?.active === 'true', 'the active request');
    expect(lastList('/api/v1/zones')).toEqual({ q: 'Example.COM', active: 'true', limit: '100' });

    await act(async () => { buttonIn(container, 'Clear filters')!.click(); });
    await waitFor(() => location() === '/', 'the cleared URL');
    await settle(SEARCH_DEBOUNCE_MS + 50);
    expect(lastList('/api/v1/zones')).toEqual({ limit: '100' });
    expect(search('Search zones…').value).toBe('');
    expect(select('zone-status-filter').value).toBe('');
    expect(buttonIn(container, 'Clear filters')).toBeUndefined();
  });

  it('reads record filters from the URL on load and sends exactly those, with the search trimmed and the type as chosen; there is no class filter (UX-27)', async () => {
    // A class in an old URL is not a filter of this table any more: managed zones are IN only, so it is not sent.
    await render(twoPageRecords, '/zones/example.test.?q=www&type=A&class=IN&active=true');
    await waitFor(() => recordIds().length === 2, 'the first record page');
    expect(listCalls(LIST_PATH).map(call => call.params)).toEqual([{ q: 'www', type: 'A', active: 'true', limit: '100' }]);
    expect(search('Search name, type, class, or value…').value).toBe('www');
    expect([select('record-type-filter').value, select('record-status-filter').value]).toEqual(['A', 'true']);
    expect(container!.querySelector('#record-class-filter')).toBeNull();

    await typeSearch(search('Search name, type, class, or value…'), '  mail  ');
    await waitFor(() => lastList(LIST_PATH)?.q === 'mail', 'the trimmed search');
    expect(lastList(LIST_PATH)).toEqual({ q: 'mail', type: 'A', active: 'true', limit: '100' });
    await act(async () => { setSelect(select('record-type-filter'), 'TXT'); });
    await waitFor(() => lastList(LIST_PATH)?.type === 'TXT', 'the type request');
    await act(async () => { setSelect(select('record-status-filter'), 'false'); });
    await waitFor(() => lastList(LIST_PATH)?.active === 'false', 'the status request');
    expect(lastList(LIST_PATH)).toEqual({ q: 'mail', type: 'TXT', active: 'false', limit: '100' });
    expect(location()).toBe('/zones/example.test.?q=mail&type=TXT&class=IN&active=false');
    expect(lastList(LIST_PATH)?.class).toBeUndefined();

    await act(async () => { buttonIn(container, 'Clear filters')!.click(); });
    await waitFor(() => !location()?.includes('q=') && !location()?.includes('type=') && !location()?.includes('active='), 'the cleared URL');
    await settle(SEARCH_DEBOUNCE_MS + 50);
    expect(lastList(LIST_PATH)).toEqual({ limit: '100' });
  });

  it('Load more sends the cursor with the same filters, appends the rows, and goes away on the last page; focus moves to the first new row', async () => {
    await render(twoPageRecords, '/zones/example.test.?type=A&active=true');
    await waitFor(() => recordIds().length === 2, 'the first record page');
    expect(count()).toBe('Showing 2 loaded; more are available');
    expect(container?.querySelector('[data-list-count]')?.getAttribute('aria-live')).toBe('polite');

    const button = loadMore()!;
    expect(button.tagName).toBe('BUTTON');
    button.focus();
    await act(async () => { button.click(); });
    await waitFor(() => recordIds().length === 3, 'the appended page');

    expect(listCalls(LIST_PATH).map(call => call.params)).toEqual([
      { type: 'A', active: 'true', limit: '100' },
      { type: 'A', active: 'true', limit: '100', cursor: 'c1' },
    ]);
    expect(recordIds()).toEqual([1, 2, 3]);
    expect(loadMore()).toBeUndefined();
    expect(count()).toBe('Showing 3 loaded; end of the list');
    expect(document.activeElement).toBe(container?.querySelector('tr[data-record-id="3"] th'));
  });

  it('a filter change drops the loaded pages and starts again from page 1 without a cursor', async () => {
    await render(twoPageRecords, '/zones/example.test.');
    await waitFor(() => recordIds().length === 2, 'the first record page');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'the second page');

    await act(async () => { setSelect(select('record-type-filter'), 'MX'); });
    await waitFor(() => lastList(LIST_PATH)?.type === 'MX', 'the filtered request');
    await waitFor(() => recordIds().length === 2, 'the filtered first page');
    expect(lastList(LIST_PATH)).toEqual({ type: 'MX', limit: '100' });
    expect(recordIds()).toEqual([1, 2]);
    expect(loadMore()).toBeDefined();
  });

  it('shows a 400 on q next to the search box, not as a page failure, and does not ask again under the app retry policy', async () => {
    const message = 'q must be printable ASCII of at most 253 characters';
    // The app's own client retries a failed read once (MGMT-024); a 400 must not be retried.
    await render(call => {
      if (call.path === ZONE_PATH) return { data: ZONE };
      if (call.path === LIST_PATH) return call.params.q ? { status: 400, data: { error: message, field: 'q' } } : page([recordFixture(1, 'www.example.test.')]);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.', createQueryClient());
    await waitFor(() => recordIds().length === 1, 'the records');

    const input = search('Search name, type, class, or value…');
    await typeSearch(input, 'café');
    await waitFor(() => Boolean(container?.querySelector('#record-search-error')), 'the search error');

    // Nothing but trimming happens client-side: the server decided.
    expect(lastList(LIST_PATH)).toEqual({ q: 'café', limit: '100' });
    const error = container!.querySelector('#record-search-error')!;
    expect(error.textContent).toBe(message);
    expect(error.getAttribute('role')).toBe('alert');
    expect(input.getAttribute('aria-invalid')).toBe('true');
    expect(input.getAttribute('aria-describedby')).toBe('record-search-error');
    expect(input.closest('div')?.contains(error)).toBe(true);
    expect(container?.querySelector('h1')?.textContent).toBe('example.test.');
    expect(buttonIn(container, 'Try again')).toBeUndefined();
    // A retry would come after the client's 1 s backoff.
    await settle(1500);
    expect(listCalls(LIST_PATH).filter(call => call.params.q)).toHaveLength(1);
  });

  it('a 412 on Load more restarts once from page 1 with a notice; a second 412 in a row is an error and nothing loops', async () => {
    await render(call => {
      if (call.path === ZONE_PATH) return { data: ZONE };
      if (call.path === LIST_PATH) {
        return call.params.cursor
          ? { status: 412, data: { error: 'zone changed since the first page; start the listing again' } }
          : page([recordFixture(1, 'a.example.test.'), recordFixture(2, 'b.example.test.')], 'c1');
      }
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.?type=A');
    await waitFor(() => recordIds().length === 2, 'the first page');

    await act(async () => { loadMore()!.click(); });
    await waitFor(() => Boolean(container?.querySelector('[data-list-restarted]')), 'the restart notice');
    await settle(100);
    expect(listCalls(LIST_PATH).map(call => call.params)).toEqual([
      { type: 'A', limit: '100' },
      { type: 'A', limit: '100', cursor: 'c1' },
      { type: 'A', limit: '100' },
    ]);
    expect(container?.querySelector('[data-list-restarted]')?.textContent).toContain('the list was reloaded from the first page');
    expect(container?.querySelector('[data-list-restarted]')?.getAttribute('role')).toBe('status');
    expect(recordIds()).toEqual([1, 2]);

    await act(async () => { loadMore()!.click(); });
    await waitFor(() => Boolean(buttonIn(container, 'Start again from the first page')), 'the second 412 error');
    await settle(300);
    expect(listCalls(LIST_PATH)).toHaveLength(4);
    expect(container?.querySelector('[role="alert"]')?.textContent).toContain('The zone changed again while loading');
    expect(loadMore()).toBeUndefined();
    expect(recordIds()).toEqual([1, 2]);

    await act(async () => { buttonIn(container, 'Start again from the first page')!.click(); });
    await waitFor(() => listCalls(LIST_PATH).length === 5 && Boolean(loadMore()), 'the explicit restart');
    expect(listCalls(LIST_PATH)[4].params).toEqual({ type: 'A', limit: '100' });
    expect(container?.querySelector('[role="alert"]')).toBeNull();
  });

  /*
   * UX-03: a zone whose cursors are bound to its revision, as the server's are
   * (API-002, test/contractServer): a cursor names the revision it was issued
   * for, every write advances the revision and must carry the ETag of the
   * version it was shown, and a cursor of an older revision is refused with
   * 412. Ids 1 and 2 are on page 1, 3 on page 2 (any filters).
   */
  function revisionBoundZone(overrides: { failCursor?: (cursor: string) => boolean } = {}): ContractServer {
    return contractServer({
      zones: [ZONE],
      records: [recordFixture(1, 'a.example.test.'), recordFixture(2, 'b.example.test.'), recordFixture(3, 'www.example.test.')],
      pageSize: 2,
      respond: request => request.method === 'GET' && request.path === LIST_PATH && request.params.cursor && overrides.failCursor?.(request.params.cursor)
        ? { status: 412, data: { error: 'zone changed since the first page; start the listing again', code: 'listing_changed' } }
        : undefined,
    });
  }
  const recordTtl = (id: number) => container?.querySelector(`tr[data-record-id="${id}"] [data-col="ttl"]`)?.textContent;
  async function editTtl(name: string, ttl: string) {
    await act(async () => { container!.querySelector<HTMLButtonElement>(`button[aria-label="Edit ${name} A"]`)!.click(); });
    await waitFor(() => Boolean(buttonIn(document.body.querySelector('[role="dialog"]'), 'Save record')), 'the record dialog');
    const ttlInput = document.body.querySelector<HTMLInputElement>('[role="dialog"] input[type="number"][max="2147483647"]')!;
    await act(async () => { setInput(ttlInput, ttl); });
    await act(async () => { buttonIn(document.body.querySelector('[role="dialog"]'), 'Save record')!.click(); });
  }

  it('after editing a record loaded by Load more, reads the listing again as deep as it was, with fresh cursors only, and keeps the edited row (UX-03)', async () => {
    const zone = revisionBoundZone();
    await render(zone, '/zones/example.test.?active=true');
    await waitFor(() => recordIds().length === 2, 'the first page');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'both pages');
    const cursorsBefore = new Set(zone.issuedCursors);
    const rowsBefore = recordIds();
    const before = listCalls(LIST_PATH).length;

    await editTtl('www.example.test.', '900');
    await waitFor(() => recordTtl(3)?.endsWith('900s') === true, 'the edited row with its new TTL');
    await settle(50);
    // Same number of rows, the edited row (from page 2) still there, in the server's order.
    expect(recordIds()).toEqual(rowsBefore);
    expect(container!.querySelector('[data-list-restarted]')).toBeNull();
    expect(count()).toBe('Showing 3 loaded; end of the list');
    // Page 1 again with the same filters, then only the cursor the new page 1 issued: none from before the write.
    const after = listCalls(LIST_PATH).slice(before).map(call => call.params);
    expect(after).toEqual([{ active: 'true', limit: '100' }, { active: 'true', limit: '100', cursor: 'rev2-p2' }]);
    expect(after.every(params => !params.cursor || !cursorsBefore.has(params.cursor))).toBe(true);
    // The rows never dropped back to page 1 on the way: the old ones stay until the new set replaces them.
    expect(container!.querySelector('[aria-busy="true"]')).toBeNull();
    // The edit was pinned to the version its dialog showed.
    expect(zone.writes().map(call => [call.method, call.ifMatch, call.status])).toEqual([['PUT', zoneEtag(1, 1), 200]]);
  });

  it('after a delete, reads the listing again as deep as it was, without the deleted row and without an old cursor (UX-03)', async () => {
    const zone = revisionBoundZone();
    await render(zone, '/zones/example.test.');
    await waitFor(() => recordIds().length === 2, 'the first page');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'both pages');
    const before = listCalls(LIST_PATH).length;
    await act(async () => { container!.querySelector<HTMLButtonElement>('button[aria-label="Delete a.example.test. A"]')!.click(); });
    await waitFor(() => Boolean(document.body.querySelector('[role="alertdialog"]')), 'the delete confirmation');
    await act(async () => { buttonIn(document.body.querySelector('[role="alertdialog"]'), 'Delete')!.click(); });
    await waitFor(() => recordIds().length === 2 && !recordIds().includes(1), 'the listing without the deleted row');
    await settle(50);
    // Page 1 of the new revision now holds 2 and 3, and has no next page: nothing else is read.
    expect(recordIds()).toEqual([2, 3]);
    expect(listCalls(LIST_PATH).slice(before).map(call => call.params)).toEqual([{ limit: '100' }]);
    expect(zone.writes().map(call => [call.method, call.ifMatch, call.status])).toEqual([['DELETE', zoneEtag(1, 1), 204]]);
  });

  it('when the zone changes again during the re-read after a write (412), falls back to page 1 once with the restart notice (UX-03)', async () => {
    let refuse = true;
    const zone = revisionBoundZone({ failCursor: () => { if (!refuse) return false; refuse = false; return true; } });
    refuse = false;
    await render(zone, '/zones/example.test.');
    await waitFor(() => recordIds().length === 2, 'the first page');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'both pages');
    const before = listCalls(LIST_PATH).length;
    // The next cursor sent is refused once: the zone changed again between the re-read's page 1 and page 2.
    refuse = true;
    await editTtl('www.example.test.', '900');
    await waitFor(() => Boolean(container?.querySelector('[data-list-restarted]')), 'the restart notice');
    await waitFor(() => recordIds().length === 2, 'page 1 again');
    await settle(100);
    expect(listCalls(LIST_PATH).slice(before).map(call => call.params)).toEqual([{ limit: '100' }, { limit: '100', cursor: 'rev2-p2' }, { limit: '100' }]);
    expect(recordIds()).toEqual([1, 2]);
    expect(loadMore()).toBeDefined();
  });

  it('the draft checklist asks the server for the apex NS instead of reading the page on screen', async () => {
    const draft = zoneFixture('example.test.', 1, { active: false });
    await render(call => {
      if (call.path === ZONE_PATH) return { data: draft };
      if (call.path === LIST_PATH && call.params.type === 'NS') return page([recordFixture(9, 'example.test.', 'NS', 'ns1.example.net.')]);
      // The table's first page holds no NS record; the apex NS would be on a later page.
      if (call.path === LIST_PATH) return page([recordFixture(1, 'a.example.test.'), recordFixture(2, 'b.example.test.')], 'c1');
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.');
    await waitFor(() => container?.querySelector('[data-step="apex-ns"]')?.getAttribute('data-state') === 'done', 'the apex NS step');

    expect(recordIds()).toEqual([1, 2]);
    expect(listCalls(LIST_PATH).some(call => call.params.cursor)).toBe(false);
    expect(listCalls(LIST_PATH).filter(call => call.params.type === 'NS').map(call => call.params)).toEqual([{ type: 'NS', class: 'IN', active: 'true', limit: '1000' }]);
    expect(buttonIn(container?.querySelector('[data-onboarding]'), 'Add apex NS')).toBeUndefined();
  });

  it('renders records in exactly the order the server returned, even when a client sort would reorder them', async () => {
    const serverOrder = [recordFixture(7, 'zz.example.test.', 'TXT', 'b'), recordFixture(3, 'aa.example.test.', 'MX', '10 mail.example.test.', false), recordFixture(5, 'mm.example.test.')];
    await render(call => {
      if (call.path === ZONE_PATH) return { data: ZONE };
      if (call.path === LIST_PATH) return page(serverOrder);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.');
    await waitFor(() => recordIds().length === 3, 'the records');

    expect(recordIds()).toEqual([7, 3, 5]);
    const headers = [...container!.querySelectorAll('table[data-records-table] thead th')];
    // Exactly the server's sort keys are sortable; only the default (name) is marked sorted.
    expect(headers.map(header => header.querySelector('button')?.getAttribute('data-sort-key') ?? null)).toEqual(['name', 'type', 'ttl', null, 'active', null]);
    expect(headers.map(header => header.getAttribute('aria-sort'))).toEqual(['ascending', null, null, null, null, null]);
    const table = container!.querySelector('table[data-records-table]')!;
    expect(document.getElementById(table.getAttribute('aria-describedby') ?? '')?.textContent).toBe('Sorted ascending by name, then type, value and id, as the server returns them.');
  });

  const recordHeader = (key: string) => container!.querySelector<HTMLButtonElement>(`table[data-records-table] thead button[data-sort-key="${key}"]`)!;
  const zoneHeader = (key: string) => container!.querySelector<HTMLButtonElement>(`table[data-zones-table] thead button[data-sort-key="${key}"]`)!;
  const ariaSorts = (table: string) => [...container!.querySelectorAll(`table[${table}] thead th`)].map(header => header.getAttribute('aria-sort'));
  const caption = (table: string) => document.getElementById(container!.querySelector(`table[${table}]`)?.getAttribute('aria-describedby') ?? '')?.textContent;
  const captionIs = (table: string, text: string) => waitFor(() => caption(table) === text, `the caption ${text}`);

  it('a sortable header sends the sort to the server, ascending then descending, keeps it in the URL, starts again from page 1 and sends it with every cursor', async () => {
    // Whatever the sort, the server answers ids 1-2 then 3: the table shows that order, never a client sort.
    await render(twoPageRecords, '/zones/example.test.?type=A');
    await waitFor(() => recordIds().length === 2, 'the first record page');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'the second page');

    expect(recordHeader('ttl').getAttribute('aria-label')).toBe('Sort by TTL, ascending');
    await act(async () => { recordHeader('ttl').click(); });
    await waitFor(() => lastList(LIST_PATH)?.sort === 'ttl', 'the ttl request');
    await waitFor(() => recordIds().length === 2, 'the first page again');
    expect(lastList(LIST_PATH)).toEqual({ type: 'A', sort: 'ttl', limit: '100' });
    expect(location()).toBe('/zones/example.test.?type=A&sort=ttl');
    expect(ariaSorts('data-records-table')).toEqual([null, null, 'ascending', null, null, null]);
    expect(container!.querySelector('th[aria-sort] svg')?.getAttribute('data-sort-direction')).toBe('ascending');
    await captionIs('data-records-table', 'Sorted ascending by TTL, then name, type, value and id, as the server returns them.');
    expect(recordHeader('ttl').getAttribute('aria-label')).toBe('Sort by TTL, descending');

    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'the second ttl page');
    expect(listCalls(LIST_PATH).at(-1)?.params).toEqual({ type: 'A', sort: 'ttl', limit: '100', cursor: 'c1' });

    await act(async () => { recordHeader('ttl').click(); });
    await waitFor(() => lastList(LIST_PATH)?.sort === '-ttl', 'the descending request');
    await waitFor(() => recordIds().length === 2, 'the first descending page');
    expect(lastList(LIST_PATH)).toEqual({ type: 'A', sort: '-ttl', limit: '100' });
    expect(location()).toBe('/zones/example.test.?type=A&sort=-ttl');
    expect(ariaSorts('data-records-table')).toEqual([null, null, 'descending', null, null, null]);
    expect(container!.querySelector('th[aria-sort] svg')?.getAttribute('data-sort-direction')).toBe('descending');
    await captionIs('data-records-table', 'Sorted descending by TTL, then name, type, value and id, as the server returns them.');
    await act(async () => { loadMore()!.click(); });
    await waitFor(() => recordIds().length === 3, 'the second descending page');
    expect(listCalls(LIST_PATH).at(-1)?.params).toEqual({ type: 'A', sort: '-ttl', limit: '100', cursor: 'c1' });
    expect(recordIds()).toEqual([1, 2, 3]);

    // Another column starts ascending; status describes which state comes first.
    await act(async () => { recordHeader('active').click(); });
    await waitFor(() => lastList(LIST_PATH)?.sort === 'active', 'the status request');
    await captionIs('data-records-table', 'Sorted ascending by status (inactive records first), then name, type, value and id, as the server returns them.');
    await act(async () => { recordHeader('active').click(); });
    await waitFor(() => lastList(LIST_PATH)?.sort === '-active', 'the descending status request');
    await captionIs('data-records-table', 'Sorted descending by status (active records first), then name, type, value and id, as the server returns them.');

    // Name ascending is the API default: it leaves the URL and the request.
    await act(async () => { recordHeader('name').click(); });
    await waitFor(() => location() === '/zones/example.test.?type=A', 'the default sort');
    await waitFor(() => lastList(LIST_PATH)?.sort === undefined, 'the default request');
    expect(lastList(LIST_PATH)).toEqual({ type: 'A', limit: '100' });
    await captionIs('data-records-table', 'Sorted ascending by name, then type, value and id, as the server returns them.');
    expect(ariaSorts('data-records-table')).toEqual(['ascending', null, null, null, null, null]);
    await act(async () => { recordHeader('name').click(); });
    await waitFor(() => lastList(LIST_PATH)?.sort === '-name', 'descending name');
    expect(location()).toBe('/zones/example.test.?type=A&sort=-name');
    await captionIs('data-records-table', 'Sorted descending by name, then type, value and id, as the server returns them.');

    // Clear filters keeps the sort: it is not a filter.
    await act(async () => { buttonIn(container, 'Clear filters')!.click(); });
    await waitFor(() => location() === '/zones/example.test.?sort=-name', 'the cleared filters');
    await settle(SEARCH_DEBOUNCE_MS + 50);
    expect(lastList(LIST_PATH)).toEqual({ sort: '-name', limit: '100' });
  });

  it('reads the sort from the URL on load, and the header is a keyboard-operable button', async () => {
    await render(twoPageRecords, '/zones/example.test.?sort=-type');
    await waitFor(() => recordIds().length === 2, 'the first record page');
    expect(listCalls(LIST_PATH).map(call => call.params)).toEqual([{ sort: '-type', limit: '100' }]);
    expect(ariaSorts('data-records-table')).toEqual([null, 'descending', null, null, null, null]);
    const header = recordHeader('type');
    expect(header.tagName).toBe('BUTTON');
    expect(header.getAttribute('type')).toBe('button');
    expect(header.getAttribute('aria-label')).toBe('Sort by Type, ascending');
    header.focus();
    expect(document.activeElement).toBe(header);
  });

  it('sends a sort from the URL that the UI does not offer, and shows the server error instead of the table', async () => {
    const message = 'sort must be one of name, -name, type, -type, ttl, -ttl, active, -active';
    await render(call => {
      if (call.path === ZONE_PATH) return { data: ZONE };
      if (call.path === LIST_PATH) return call.params.sort === 'size' ? { status: 400, data: { error: message, field: 'sort' } } : page([recordFixture(1, 'a.example.test.')]);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.?sort=size');
    await waitFor(() => Boolean(container?.textContent?.includes(message)), 'the server message');
    expect(listCalls(LIST_PATH).map(call => call.params)).toEqual([{ sort: 'size', limit: '100' }]);
    expect(container!.querySelector('table[data-records-table]')).toBeNull();
  });

  it('zone headers sort by name and status on the server, and the caption follows', async () => {
    await render(call => {
      if (call.path === '/api/v1/zones') return call.params.cursor === 'z1' ? page([zoneFixture('c.test.', 3)]) : page([zoneFixture('a.test.', 1), zoneFixture('b.test.', 2)], 'z1');
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/');
    await waitFor(() => zoneNames().length === 2, 'the first zone page');
    await captionIs('data-zones-table', 'Sorted ascending by name, as the server returns them.');
    expect([...container!.querySelectorAll('table[data-zones-table] thead button[data-sort-key]')].map(button => button.getAttribute('data-sort-key'))).toEqual(['name', 'active']);
    await act(async () => { loadMore('Load more zones')!.click(); });
    await waitFor(() => zoneNames().length === 3, 'the second zone page');

    await act(async () => { zoneHeader('active').click(); });
    await waitFor(() => lastList('/api/v1/zones')?.sort === 'active', 'the status request');
    await waitFor(() => zoneNames().length === 2, 'page 1 again');
    expect(location()).toBe('/?sort=active');
    expect(ariaSorts('data-zones-table')).toEqual([null, null, null, 'ascending', null]);
    await captionIs('data-zones-table', 'Sorted ascending by status (inactive zones first), then name, as the server returns them.');
    await act(async () => { loadMore('Load more zones')!.click(); });
    await waitFor(() => zoneNames().length === 3, 'the second status page');
    expect(listCalls('/api/v1/zones').at(-1)?.params).toEqual({ sort: 'active', limit: '100', cursor: 'z1' });

    await act(async () => { zoneHeader('active').click(); });
    await waitFor(() => lastList('/api/v1/zones')?.sort === '-active', 'the descending status request');
    await captionIs('data-zones-table', 'Sorted descending by status (active zones first), then name, as the server returns them.');
    await act(async () => { zoneHeader('name').click(); });
    await waitFor(() => location() === '/', 'the default zone sort');
    await captionIs('data-zones-table', 'Sorted ascending by name, as the server returns them.');
    await act(async () => { zoneHeader('name').click(); });
    await waitFor(() => lastList('/api/v1/zones')?.sort === '-name', 'descending names');
    await captionIs('data-zones-table', 'Sorted descending by name, as the server returns them.');
    expect(zoneNames()).toEqual(['a.test.', 'b.test.']);
  });

  it('shows every row the server returned for a search, with no client-side filter on top', async () => {
    // The server is the only definition of a match; this row does not contain "mail" under any JS lower-casing.
    await render(call => {
      if (call.path === ZONE_PATH) return { data: ZONE };
      if (call.path === LIST_PATH) return page([recordFixture(4, 'www.example.test.')]);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/zones/example.test.?q=MAIL');
    await waitFor(() => recordIds().length === 1, 'the server rows');
    expect(lastList(LIST_PATH)).toEqual({ q: 'MAIL', limit: '100' });
    expect(recordIds()).toEqual([4]);
  });

  it('shows the zones the server matched for a search with surrounding spaces, which a JS toLowerCase filter on the raw input would hide', async () => {
    await render(call => {
      if (call.path === '/api/v1/zones') return page([zoneFixture('example.com.', 2), zoneFixture('a.example.net.', 1)]);
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/?q=%20%20EXAMPLE%20%20');
    await waitFor(() => zoneNames().length === 2, 'the server zones');
    expect(lastList('/api/v1/zones')).toEqual({ q: 'EXAMPLE', limit: '100' });
    // Server order, not a client sort by name.
    expect(zoneNames()).toEqual(['example.com.', 'a.example.net.']);
    // The filter this table used to apply on the raw input would have hidden both rows.
    expect(['example.com.', 'a.example.net.'].filter(name => name.toLowerCase().includes('  EXAMPLE  '.toLowerCase()))).toEqual([]);
    expect(container?.querySelector('table[data-zones-table] th[aria-sort="ascending"]')?.textContent).toBe('Zone name');
  });

  it('pages zones with Load more and the same filters', async () => {
    await render(call => {
      if (call.path === '/api/v1/zones') return call.params.cursor === 'z1' ? page([zoneFixture('c.test.', 3)]) : page([zoneFixture('a.test.', 1), zoneFixture('b.test.', 2)], 'z1');
      throw new Error(`Unexpected request: ${call.path}`);
    }, '/?active=true');
    await waitFor(() => zoneNames().length === 2, 'the first zone page');
    await act(async () => { loadMore('Load more zones')!.click(); });
    await waitFor(() => zoneNames().length === 3, 'the second zone page');
    expect(listCalls('/api/v1/zones').map(call => call.params)).toEqual([{ active: 'true', limit: '100' }, { active: 'true', limit: '100', cursor: 'z1' }]);
    expect(zoneNames()).toEqual(['a.test.', 'b.test.', 'c.test.']);
    expect(loadMore('Load more zones')).toBeUndefined();
  });
});
