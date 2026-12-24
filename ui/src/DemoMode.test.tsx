import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { TableDensityProvider } from './components/TableDensityProvider';
import { ThemeProvider } from './components/ThemeProvider';
import { I18nProvider } from './i18n/I18nProvider';
import { DEMO_FIXTURE } from './lib/demoData';
import { RECORD_TYPES } from './lib/recordTypes';
import { setDemoMode } from './lib/session';
import ManagementApp from './ManagementApp';

/*
 * UI-008: the demo is never presented as live data and never reaches a
 * server. On every page it sends no request, offers no write, and shows the
 * same persistent "Demo data" notice.
 */

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 200; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

// Every control that would write to the server, as the English UI names it.
const WRITE_CONTROLS = ['New zone', 'Create the first zone', 'Delete', 'Edit SOA', 'Deactivate zone', 'New record', 'Add record', 'Edit', 'Add apex NS', 'Activate zone', 'Export zone'];

describe('the read-only demo', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
    window.history.pushState({}, '', '/');
  });

  async function renderDemoAt(path: string) {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => { throw new Error(`the demo sent a request: ${input.toString()}`); });
    vi.stubGlobal('fetch', fetchMock);
    setDemoMode(true);
    localStorage.setItem('rdns_locale', 'en');
    window.history.pushState({}, '', path);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(ThemeProvider, null, createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo: true, onLogout: () => {} }))))));
    return fetchMock;
  }

  const text = () => container!.textContent ?? '';
  const banner = () => container!.querySelector<HTMLElement>('main [data-demo-banner]');
  const buttons = () => [...container!.querySelectorAll<HTMLButtonElement>('main button')];
  const writeControls = () => buttons()
    .map(button => (button.getAttribute('aria-label') ?? button.textContent ?? '').trim())
    .filter(name => WRITE_CONTROLS.some(control => name === control || name.startsWith(`${control} `)));
  const recordRows = () => [...container!.querySelectorAll('[data-records-table] tbody tr')];

  const pages: Array<[string, string, () => boolean]> = [
    ['/', 'the zones list', () => container!.querySelectorAll('[data-zone-name]').length === DEMO_FIXTURE.zones.length],
    ['/zones/example.com.', 'the example zone', () => recordRows().length > 0],
    ['/zones/internal.example.test.', 'the draft checklist', () => Boolean(container!.querySelector('[data-step="apex-ns"][data-state="pending"]'))],
    ['/status', 'the status page', () => Boolean(container!.querySelector('[data-status-item="process"]')) && text().includes('demo')],
    ['/forward-zones', 'the forward zones', () => container!.querySelectorAll('[data-forward-zone]').length === 2],
    ['/settings', 'the capabilities', () => text().includes('Server demo · API v1 · Authoritative and recursive resolver')],
    ['/analytics', 'the runtime sample', () => text().includes('Cache hits')],
    ['/import', 'the import page', () => Boolean(container!.querySelector('[data-demo-import-note]'))],
  ];

  for (const [path, label, ready] of pages) {
    it(`on ${path} shows the demo notice, offers no write and sends no request`, async () => {
      const fetchMock = await renderDemoAt(path);
      await waitFor(ready, label);
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 50)); });

      expect(banner(), 'the demo notice').not.toBeNull();
      expect(banner()!.textContent).toContain('Demo data');
      expect(banner()!.textContent).toContain('not read from a server');
      expect(writeControls()).toEqual([]);
      expect(fetchMock).not.toHaveBeenCalled();
    });
  }

  it('lets nothing be imported: the file, mode and preview controls are disabled', async () => {
    const fetchMock = await renderDemoAt('/import');
    await waitFor(() => Boolean(container!.querySelector('[data-demo-import-note]')), 'the import page');
    expect(container!.querySelector<HTMLInputElement>('main input[type="file"]')!.disabled).toBe(true);
    expect(container!.querySelector<HTMLSelectElement>('main select')!.disabled).toBe(true);
    expect(buttons().find(button => button.textContent?.trim() === 'Validate and preview')?.disabled).toBe(true);
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('pages the example zone with Load more and shows every catalog type without a request', async () => {
    const fetchMock = await renderDemoAt('/zones/example.com.');
    const total = DEMO_FIXTURE.records.filter(record => record.zone === 'example.com.').length;
    await waitFor(() => recordRows().length > 0, 'the first page');
    expect(recordRows().length).toBeLessThan(total);
    const loadMore = () => buttons().find(button => button.textContent?.trim() === 'Load more records');
    while (loadMore()) {
      const before = recordRows().length;
      await act(async () => { loadMore()!.click(); });
      await waitFor(() => recordRows().length > before, 'the next page');
    }
    expect(recordRows()).toHaveLength(total);
    const shownTypes = new Set(recordRows().map(row => row.querySelector('td')?.textContent?.trim()));
    expect(RECORD_TYPES.filter(type => !shownTypes.has(type))).toEqual([]);
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
