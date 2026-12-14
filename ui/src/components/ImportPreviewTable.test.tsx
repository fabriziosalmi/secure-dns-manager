import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it } from 'vitest';
import { I18nProvider } from '../i18n/I18nProvider';
import { filterPreview, previewRows, type ImportRecord, type RecordChange } from '../lib/importPreview';
import { ImportPreviewTable } from './ImportPreviewTable';
import { TableDensityProvider } from './TableDensityProvider';

/*
 * UI-007: the import preview's record table has search, type and status
 * filters, the record table's sort keys, Clear filters, and pages of 100 rows
 * with Load more. Which rows it shows, and in what order, is checked against
 * filterPreview, whose semantics lib/importPreview.test.ts compares with the
 * documented API rules.
 */
const record = (index: number): ImportRecord => ({
  name: index % 7 === 0 ? `Mail-${index}.example.test.` : `host-${String(index).padStart(3, '0')}.example.test.`,
  rtype: index % 5 === 0 ? 'TXT' : 'A',
  rclass: 'IN',
  ttl: [300, 60, 3600, 900][index % 4],
  rdata: index % 5 === 0 ? `"v=Mixed${index} MAILBOX"` : `192.0.2.${index % 250}`,
  active: index % 3 !== 0,
});
const CHANGES: RecordChange[] = Array.from({ length: 230 }, (_, index) => (index % 11 === 0
  ? { action: 'delete', before: record(index), after: null }
  : { action: 'create', before: null, after: record(index) }));
const ROWS = previewRows(CHANGES);

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}
function setSelect(select: HTMLSelectElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLSelectElement.prototype, 'value')!.set!.call(select, value);
  select.dispatchEvent(new Event('change', { bubbles: true }));
}

describe('import preview table', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
  });

  async function render(changes: RecordChange[] = CHANGES) {
    localStorage.setItem('rdns_locale', 'en');
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ImportPreviewTable, { changes })))));
  }
  const shown = () => [...container!.querySelectorAll('tr[data-preview-position]')].map(row => Number(row.getAttribute('data-preview-position')));
  const button = (text: string) => [...container!.querySelectorAll<HTMLButtonElement>('button')].find(element => element.textContent?.trim() === text);
  const search = () => container!.querySelector<HTMLInputElement>('input[type="search"]')!;
  const select = (id: string) => container!.querySelector<HTMLSelectElement>(`#${id}`)!;
  const header = (key: string) => container!.querySelector<HTMLButtonElement>(`thead button[data-sort-key="${key}"]`)!;
  const count = () => container!.querySelector('[data-list-count]')?.textContent;
  const expected = (q: string, type: string, active: string, sort: string) => filterPreview(ROWS, { q, type, active, sort }).map(row => row.id);
  async function loadAll() {
    while (button('Load more changes')) await act(async () => { button('Load more changes')!.click(); });
  }

  it('shows 100 rows at a time in the default order, Load more appends the next 100 until the end, focusing the first new row', async () => {
    await render();
    const all = expected('', '', '', '');
    expect(all).toHaveLength(230);
    expect(shown()).toEqual(all.slice(0, 100));
    expect(count()).toBe('Showing 100 loaded; more are available');
    await act(async () => { button('Load more changes')!.click(); });
    expect(shown()).toEqual(all.slice(0, 200));
    const more = button('Load more changes')!;
    more.focus();
    await act(async () => { more.click(); });
    expect(shown()).toEqual(all);
    expect(count()).toBe('Showing 230 loaded; end of the list');
    expect(button('Load more changes')).toBeUndefined();
    expect(document.activeElement).toBe(container!.querySelectorAll('tr[data-preview-position]')[200].querySelector('th'));
    // Exactly the record table's sort keys, the name column marked by default.
    expect([...container!.querySelectorAll('thead button[data-sort-key]')].map(element => element.getAttribute('data-sort-key'))).toEqual(['name', 'type', 'ttl', 'active']);
    expect([...container!.querySelectorAll('thead th')].map(th => th.getAttribute('aria-sort'))).toEqual([null, 'ascending', null, null, null, null, null]);
  });

  it('filters by a mixed-case search, type and status with the server semantics, and starts again from the first 100 rows', async () => {
    await render();
    await act(async () => { button('Load more changes')!.click(); });
    await act(async () => { setInput(search(), '  MiXeD  '); });
    expect(shown()).toEqual(expected('MiXeD', '', '', '').slice(0, 100));
    expect(shown().length).toBeGreaterThan(0);
    await act(async () => { setInput(search(), ''); });
    await act(async () => { setSelect(select('preview-type-filter'), 'A'); });
    await act(async () => { setSelect(select('preview-status-filter'), 'false'); });
    expect(shown()).toEqual(expected('', 'A', 'false', '').slice(0, 100));
    await act(async () => { setInput(search(), 'HOST-1'); });
    await loadAll();
    expect(shown()).toEqual(expected('HOST-1', 'A', 'false', ''));
    expect([...select('preview-type-filter').options].map(option => option.value)).toEqual(['', 'A', 'TXT']);
    expect([...select('preview-status-filter').options].map(option => option.textContent)).toEqual(['All statuses', 'Active', 'Inactive']);
  });

  it('sorts by every key both ways, keeping the filters, with aria-sort on the sorted column only', async () => {
    await render();
    await act(async () => { setSelect(select('preview-status-filter'), 'true'); });
    for (const [key, sort] of [['name', '-name'], ['type', 'type'], ['type', '-type'], ['ttl', 'ttl'], ['ttl', '-ttl'], ['active', 'active'], ['active', '-active'], ['name', 'name']]) {
      await act(async () => { header(key).click(); });
      expect(shown()).toHaveLength(100);
      await loadAll();
      expect(shown(), sort).toEqual(expected('', '', 'true', sort === 'name' ? '' : sort));
      const marked = [...container!.querySelectorAll('thead th[aria-sort]')].map(th => [th.querySelector('button')?.getAttribute('data-sort-key'), th.getAttribute('aria-sort')]);
      expect(marked).toEqual([[key, sort.startsWith('-') ? 'descending' : 'ascending']]);
    }
  });

  it('Clear filters drops search, type and status, keeps the sort, and moves focus to the search box', async () => {
    await render();
    await act(async () => { header('ttl').click(); });
    await act(async () => { setInput(search(), 'mail'); });
    await act(async () => { setSelect(select('preview-type-filter'), 'TXT'); });
    expect(shown()).toEqual(expected('mail', 'TXT', '', 'ttl'));
    const clear = button('Clear filters')!;
    clear.focus();
    await act(async () => { clear.click(); });
    expect(search().value).toBe('');
    expect(select('preview-type-filter').value).toBe('');
    expect(shown()).toEqual(expected('', '', '', 'ttl').slice(0, 100));
    expect(button('Clear filters')).toBeUndefined();
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 0)); });
    expect(document.activeElement).toBe(search());
  });

  it('shows the server refusal of a search in the UI language, by its code, and no rows', async () => {
    await render();
    await act(async () => { setInput(search(), 'café'); });
    // The server's invalid_search, with its max_length param, in the UI language (UI-005), not its English text.
    expect(container!.querySelector('#preview-search-error')?.textContent).toBe('Search text must be printable ASCII, at most 253 characters.');
    expect(search().getAttribute('aria-invalid')).toBe('true');
    expect(shown()).toEqual([]);
  });

  it('marks inactive rows as such in text and style', async () => {
    await render(CHANGES.slice(0, 4));
    const rows = [...container!.querySelectorAll<HTMLTableRowElement>('tr[data-preview-position]')];
    for (const row of rows) {
      const active = (CHANGES[Number(row.dataset.previewPosition)].after ?? CHANGES[Number(row.dataset.previewPosition)].before!).active;
      expect(row.hasAttribute('data-inactive')).toBe(!active);
      expect(row.querySelector('[data-state-label]')?.textContent).toBe(active ? 'Active' : 'Inactive');
    }
  });
});
