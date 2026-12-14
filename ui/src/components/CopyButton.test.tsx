import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, Route, Routes } from 'react-router';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { CopyButton } from './CopyButton';
import { TableDensityProvider } from './TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import { ensureAnnouncer } from '../lib/announce';
import { ZoneDetail } from '../pages/ZoneDetail';
import { Zones } from '../pages/Zones';

/*
 * rustcd's copy buttons: next to a value, copy it exactly, name what they
 * copy, and announce the result politely; without the Clipboard API they fall
 * back to a textarea and execCommand.
 */

const ZONE = {
  id: 1, name: 'example.test.', soa_mname: 'ns1.example.test.', soa_rname: 'hostmaster.example.test.', soa_serial: 2026110607, soa_refresh: 3600, soa_retry: 900,
  soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: '"zone-1-revision-1"',
};
const TXT = { id: 11, zone_id: 1, name: '_dmarc.example.test.', rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: '"v=DMARC1; p=none" "; rua=mailto:d@example.test"', active: true };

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

/** An accessible name as browsers compute it here: aria-labelledby, then aria-label, else the content, where a nested control contributes its own aria-label. */
function accessibleName(element: Element): string {
  const labelledBy = element.getAttribute('aria-labelledby');
  if (labelledBy) return labelledBy.split(/\s+/).map(id => document.getElementById(id)?.textContent ?? '').join(' ');
  const label = element.getAttribute('aria-label');
  if (label) return label;
  return [...element.childNodes].map(node => node.nodeType === Node.TEXT_NODE ? node.textContent ?? ''
    : node instanceof Element && node.getAttribute('aria-hidden') !== 'true' ? accessibleName(node) : '').join('');
}

const announcer = () => document.querySelector<HTMLElement>('[data-announcer]');
// The region may end with the no-break space (U+00A0) that makes a repeated message a change.
const announced = () => announcer()?.textContent?.replace(/\s$/, '');

describe('copy buttons', () => {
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
    delete (navigator as unknown as Record<string, unknown>).clipboard;
    delete (document as unknown as Record<string, unknown>).execCommand;
    if (announcer()) announcer()!.textContent = '';
  });

  function useClipboard(writeText: (value: string) => Promise<void>) {
    const spy = vi.fn(writeText);
    Object.defineProperty(navigator, 'clipboard', { value: { writeText: spy }, configurable: true });
    return spy;
  }

  async function renderButton(value: string, what: string, locale: 'en' | 'it' = 'en') {
    // The shell creates the live region when it mounts; it is there, empty, before any copy.
    ensureAnnouncer().textContent = '';
    localStorage.setItem('rdns_locale', locale);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(CopyButton, { value, what }))));
    return container.querySelector<HTMLButtonElement>('button[data-copy-button]')!;
  }

  it('copies the exact value with the Clipboard API, names what it copies, and announces "Copied" politely', async () => {
    const writeText = useClipboard(async () => {});
    const button = await renderButton(' "a b" \\ ', 'zone name example.test.');
    expect(button.getAttribute('aria-label')).toBe('Copy zone name example.test.');
    expect(button.getAttribute('title')).toBe('Copy zone name example.test.');
    expect(button.textContent).toBe('');
    await act(async () => { button.click(); });
    await settle();
    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText).toHaveBeenCalledWith(' "a b" \\ ');
    expect(button.dataset.copied).toBe('yes');
    expect(announcer()?.getAttribute('role')).toBe('status');
    expect(announcer()?.getAttribute('aria-live')).toBe('polite');
    expect(announced()).toBe('Copied zone name example.test.');
    // The same copy again is a change of the region, so it is read again.
    const first = announcer()?.textContent;
    await act(async () => { button.click(); });
    await settle();
    expect(announcer()?.textContent).not.toBe(first);
    expect(announced()).toBe('Copied zone name example.test.');
  });

  it('falls back to a textarea and execCommand when the Clipboard API is not there, and gives focus back', async () => {
    let copied: string | null = null;
    Object.defineProperty(document, 'execCommand', { configurable: true, value: vi.fn((command: string) => {
      copied = command === 'copy' ? (document.activeElement instanceof HTMLTextAreaElement ? document.activeElement.value : document.querySelector<HTMLTextAreaElement>('body > textarea')?.value ?? null) : null;
      return true;
    }) });
    const button = await renderButton('192.0.2.10', 'value of www.example.test. A', 'it');
    button.focus();
    await act(async () => { button.click(); });
    await settle();
    expect(copied).toBe('192.0.2.10');
    expect(document.querySelector('body > textarea')).toBeNull();
    expect(document.activeElement).toBe(button);
    expect(button.getAttribute('aria-label')).toBe('Copia value of www.example.test. A');
    expect(announced()).toBe('Copiato: value of www.example.test. A');
  });

  it('says so when nothing could copy', async () => {
    useClipboard(async () => { throw new Error('denied'); });
    Object.defineProperty(document, 'execCommand', { configurable: true, value: vi.fn(() => false) });
    const button = await renderButton('x', 'SOA serial');
    await act(async () => { button.click(); });
    await settle();
    expect(button.dataset.copied).toBe('no');
    expect(announced()).toBe('Could not copy SOA serial');
  });

  async function renderPage(path: string) {
    ensureAnnouncer().textContent = '';
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL) => {
      const url = new URL(input.toString(), 'http://localhost');
      const body = url.pathname === '/api/v1/zones' ? { items: [ZONE], next_cursor: null }
        : url.pathname === '/api/v1/zones/example.test' ? ZONE
          : url.pathname === '/api/v1/zones/example.test/records' ? { items: [TXT], next_cursor: null } : {};
      return new Response(JSON.stringify(body), { status: 200, headers: { 'Content-Type': 'application/json' } });
    }));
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

  const copyButton = (name: string) => container!.querySelector<HTMLButtonElement>(`button[data-copy-button][aria-label="${name}"]`);

  it('sits next to the zone name in the zones list, which keeps its text', async () => {
    const writeText = useClipboard(async () => {});
    await renderPage('/');
    await waitFor(() => container!.querySelector('tr[data-zone-name]') !== null, 'the zone row');
    const header = container!.querySelector('tr[data-zone-name] th')!;
    expect(header.textContent).toBe('example.test.');
    // The row header is named by the zone alone, not by its copy button too.
    expect(accessibleName(header)).toBe('example.test.');
    const button = copyButton('Copy zone name example.test.');
    expect(header.contains(button)).toBe(true);
    await act(async () => { button!.click(); });
    await settle();
    expect(writeText).toHaveBeenLastCalledWith('example.test.');
    expect(announced()).toBe('Copied zone name example.test.');
  });

  it('copies the zone name, the record name, the RDATA and the SOA serial on a zone page, exactly', async () => {
    const writeText = useClipboard(async () => {});
    await renderPage('/zones/example.test.');
    await waitFor(() => container!.querySelector('tr[data-record-id]') !== null, 'the record row');
    expect(container!.querySelector('h1')?.textContent).toBe('example.test.');
    expect(container!.querySelector('[data-soa-field="soa_serial"]')?.textContent).toBe('2026110607');
    expect(container!.querySelector('tr[data-record-id] th')?.textContent).toBe('_dmarc.example.test.');
    expect(accessibleName(container!.querySelector('tr[data-record-id] th')!)).toBe('_dmarc.example.test.');
    const cases: [string, string][] = [
      ['Copy zone name example.test.', 'example.test.'],
      ['Copy record name _dmarc.example.test.', '_dmarc.example.test.'],
      ['Copy value of _dmarc.example.test. TXT', TXT.rdata],
      ['Copy SOA serial', '2026110607'],
    ];
    for (const [name, value] of cases) {
      const button = copyButton(name);
      expect(button, name).not.toBeNull();
      await act(async () => { button!.click(); });
      await settle();
      expect(writeText).toHaveBeenLastCalledWith(value);
      expect(announced()).toBe(name.replace(/^Copy /, 'Copied '));
    }
  });
});
