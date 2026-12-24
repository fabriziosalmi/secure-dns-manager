import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { TableDensityProvider } from './TableDensityProvider';
import { ThemeProvider } from './ThemeProvider';
import { PALETTE_ZONE_LIMIT } from './CommandPalette';
import { I18nProvider } from '../i18n/I18nProvider';
import { SEARCH_DEBOUNCE_MS } from '../hooks/useListFilters';
import { setDemoMode, setToken } from '../lib/session';
import ManagementApp from '../ManagementApp';

/*
 * The command palette (rustcd's Cmd K): a dialog with a WAI-ARIA combobox that
 * offers the pages and the zones the server returns for what is typed.
 */

type Call = { path: string; params: Record<string, string> };

const zone = (name: string, id: number, active = true) => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: id, soa_refresh: 3600, soa_retry: 900,
  soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active, revision: 1, etag: `"zone-${id}-revision-1"`,
});

async function settle(ms = 10) {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function press(target: Element | Document, key: string, init: KeyboardEventInit = {}) {
  await act(async () => { target.dispatchEvent(new KeyboardEvent('keydown', { key, bubbles: true, cancelable: true, ...init })); });
}

describe('the command palette', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let calls: Call[] = [];

  afterEach(async () => {
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    calls = [];
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
    delete (navigator as unknown as Record<string, unknown>).platform;
    window.history.pushState({}, '', '/');
  });

  /** Renders the signed-in app against a stub API; `search` answers GET /zones with q, as the server would. */
  async function render(search: (q: string, limit: string) => unknown[] = () => [], { demo = false } = {}) {
    localStorage.setItem('rdns_locale', 'en');
    if (demo) {
      setDemoMode(true);
      vi.stubGlobal('fetch', vi.fn(async () => { throw new Error('the demo sent a request'); }));
    } else {
      setToken('test-token');
      vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
        const url = new URL(input.toString(), 'http://localhost');
        const call = { path: url.pathname, params: Object.fromEntries(url.searchParams) };
        calls.push(call);
        const json = (data: unknown) => new Response(JSON.stringify(data), { status: 200, headers: { 'Content-Type': 'application/json' } });
        if (call.path === '/api/v1/health') return json({ status: 'ok', process: 'ok', database: 'ok', warnings: [] });
        if (call.path === '/api/v1/zones' && call.params.q !== undefined) return json({ items: search(call.params.q, call.params.limit), next_cursor: null });
        if (call.path === '/api/v1/zones') return json({ items: [zone('listed.example.', 1)], next_cursor: null });
        return json({});
      }));
    }
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(ThemeProvider, null, createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo, onLogout: () => {} }))))));
    await waitFor(() => container!.querySelector('h1') !== null, 'the page heading');
  }

  const dialog = () => document.querySelector<HTMLElement>('[data-command-palette] [role="dialog"]');
  const input = () => dialog()?.querySelector<HTMLInputElement>('input[role="combobox"]') ?? null;
  const options = () => [...(dialog()?.querySelectorAll<HTMLElement>('[role="option"]') ?? [])];
  const optionText = () => options().map(option => option.querySelector('span')?.textContent);
  const activeOption = () => { const id = input()?.getAttribute('aria-activedescendant'); return id ? document.getElementById(id) : null; };
  const status = () => dialog()?.querySelector('[data-palette-status]')?.textContent;
  const sidebarTrigger = () => container!.querySelector<HTMLButtonElement>('aside [data-palette-trigger]')!;
  const searchCalls = () => calls.filter(call => call.path === '/api/v1/zones' && call.params.q !== undefined);

  it('opens with Ctrl+K off Apple platforms, as a modal combobox listing the pages, and shows the Ctrl K hint', async () => {
    await render();
    expect(sidebarTrigger().textContent).toContain('Ctrl K');
    expect(sidebarTrigger().getAttribute('aria-keyshortcuts')).toBe('Control+K');
    await press(document.body, 'k', { metaKey: true });
    expect(dialog()).toBeNull();
    await press(document.body, 'k', { ctrlKey: true });
    expect(dialog()).not.toBeNull();
    expect(dialog()!.getAttribute('aria-modal')).toBe('true');
    expect(document.activeElement).toBe(input());
    expect(input()!.getAttribute('aria-expanded')).toBe('true');
    const list = document.getElementById(input()!.getAttribute('aria-controls')!)!;
    expect(list.getAttribute('role')).toBe('listbox');
    expect(optionText()).toEqual(['DNS zones', 'Import zone', 'Forward zones', 'Analytics', 'Audit log', 'Server status', 'Settings']);
    expect(activeOption()).toBe(options()[0]);
    expect(options()[0].getAttribute('aria-selected')).toBe('true');
    expect(status()).toBe('7 pages. Type to search zones too.');
    expect(dialog()!.querySelector('[role="status"]')?.getAttribute('aria-live')).toBe('polite');
  });

  it('opens with Cmd+K on Apple platforms, and shows the Cmd K hint', async () => {
    Object.defineProperty(navigator, 'platform', { value: 'MacIntel', configurable: true });
    await render();
    expect(sidebarTrigger().textContent).toContain('Cmd K');
    expect(sidebarTrigger().getAttribute('aria-keyshortcuts')).toBe('Meta+K');
    await press(document.body, 'k', { ctrlKey: true });
    expect(dialog()).toBeNull();
    await press(document.body, 'k', { metaKey: true });
    expect(dialog()).not.toBeNull();
  });

  it('opens from a text field with the shortcut, as rustcd does, and never takes plain typing', async () => {
    await render();
    await waitFor(() => container!.querySelector('input[type="search"]') !== null, 'the zone search box');
    const search = container!.querySelector<HTMLInputElement>('input[type="search"]')!;
    search.focus();
    await press(search, 'k');
    await press(search, '/');
    expect(dialog()).toBeNull();
    await press(search, 'k', { ctrlKey: true });
    expect(dialog()).not.toBeNull();
  });

  it('opens from the sidebar search, and Escape closes it and gives focus back to that control', async () => {
    await render();
    const trigger = sidebarTrigger();
    expect(trigger.getAttribute('aria-haspopup')).toBe('dialog');
    trigger.focus();
    await act(async () => { trigger.click(); });
    expect(dialog()).not.toBeNull();
    expect(document.activeElement).toBe(input());
    await press(input()!, 'Escape');
    expect(dialog()).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it('moves the active option with the arrow keys, Home and End, and opens the active page on Enter', async () => {
    await render();
    await press(document.body, 'k', { ctrlKey: true });
    const field = input()!;
    await press(field, 'ArrowDown');
    expect(activeOption()?.textContent).toContain('Import zone');
    expect(options()[1].getAttribute('aria-selected')).toBe('true');
    expect(options()[0].getAttribute('aria-selected')).toBe('false');
    await press(field, 'ArrowUp');
    await press(field, 'ArrowUp');
    expect(activeOption()?.textContent).toContain('Settings');
    await press(field, 'Home');
    expect(activeOption()?.textContent).toContain('DNS zones');
    await press(field, 'End');
    expect(activeOption()?.textContent).toContain('Settings');
    await press(field, 'ArrowUp');
    expect(activeOption()?.textContent).toContain('Server status');
    await press(field, 'Enter');
    expect(dialog()).toBeNull();
    await waitFor(() => window.location.pathname === '/status', 'the status page');
  });

  it('asks the server for zones with q once typing pauses, shows them as returned, and opens the chosen zone', async () => {
    // The server decides what matches: this answer does not contain the typed text, and is shown anyway.
    await render(q => q === 'exa' ? [zone('alpha.test.', 7), zone('beta.test.', 8, false)] : []);
    await press(document.body, 'k', { ctrlKey: true });
    const field = input()!;
    await act(async () => { setInput(field, 'e'); });
    await act(async () => { setInput(field, 'ex'); });
    await act(async () => { setInput(field, '  exa '); });
    expect(searchCalls()).toEqual([]);
    expect(status()).toBe('Searching zones…');
    await settle(SEARCH_DEBOUNCE_MS + 100);
    await waitFor(() => options().some(option => option.dataset.paletteOption === 'zone'), 'the zone options');
    expect(searchCalls()).toEqual([{ path: '/api/v1/zones', params: { q: 'exa', limit: String(PALETTE_ZONE_LIMIT) } }]);
    expect(optionText()).toEqual(['alpha.test.', 'beta.test.']);
    expect(options()[1].textContent).toContain('Zone · Inactive');
    expect(status()).toBe('2 results');
    await press(field, 'End');
    expect(activeOption()?.textContent).toContain('beta.test.');
    await press(field, 'Enter');
    expect(dialog()).toBeNull();
    await waitFor(() => window.location.pathname === '/zones/beta.test.', 'the zone page');
    expect(searchCalls()).toHaveLength(1);
  });

  it('says when nothing matches, and collapses the empty list', async () => {
    await render(() => []);
    await press(document.body, 'k', { ctrlKey: true });
    const field = input()!;
    await act(async () => { setInput(field, 'zzz-nothing'); });
    await settle(SEARCH_DEBOUNCE_MS + 100);
    await waitFor(() => status() === 'No page or zone matches.', 'the no-result status');
    expect(options()).toEqual([]);
    expect(field.getAttribute('aria-expanded')).toBe('false');
    expect(dialog()!.querySelector('[data-palette-empty]')?.textContent).toBe('No page or zone matches.');
    expect(searchCalls().map(call => call.params.q)).toEqual(['zzz-nothing']);
  });

  it('offers the matching page without a zone request while the text is a page name', async () => {
    await render(() => []);
    await press(document.body, 'k', { ctrlKey: true });
    await act(async () => { setInput(input()!, 'sett'); });
    expect(optionText()).toEqual(['Settings']);
    expect(status()).toBe('Searching zones…');
  });

  it('searches the demo zones through the demo transport, with no request to a server', async () => {
    await render(undefined, { demo: true });
    await press(document.body, 'k', { ctrlKey: true });
    await act(async () => { setInput(input()!, 'in-addr'); });
    await settle(SEARCH_DEBOUNCE_MS + 100);
    await waitFor(() => options().some(option => option.dataset.paletteOption === 'zone'), 'the demo zone option');
    expect(optionText()).toEqual(['2.0.192.in-addr.arpa.']);
    expect(fetch).not.toHaveBeenCalled();
  });

  it('is translated', async () => {
    await render();
    localStorage.setItem('rdns_locale', 'it');
    if (root) await act(async () => root?.unmount());
    container!.remove();
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(ThemeProvider, null, createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo: false, onLogout: () => {} }))))));
    await waitFor(() => container!.querySelector('h1') !== null, 'the page heading');
    expect(sidebarTrigger().textContent).toContain('Cerca pagine e zone');
    expect(sidebarTrigger().textContent).toContain('Cerca');
    await press(document.body, 'k', { ctrlKey: true });
    expect(input()!.getAttribute('aria-label')).toBe('Cerca pagine e zone');
    expect(status()).toBe('7 pagine. Scrivi per cercare anche le zone.');
  });
});
