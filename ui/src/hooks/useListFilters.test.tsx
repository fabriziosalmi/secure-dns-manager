import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { MemoryRouter, useLocation, useNavigate } from 'react-router';
import { SEARCH_DEBOUNCE_MS, useListFilters } from './useListFilters';

function Harness() {
  const filters = useListFilters(['q', 'active'] as const);
  const location = useLocation();
  const navigate = useNavigate();
  return createElement('div', null,
    createElement('input', { 'aria-label': 'search', value: filters.search, onChange: (event: { target: HTMLInputElement }) => filters.setSearch(event.target.value) }),
    createElement('button', { type: 'button', onClick: filters.clear }, 'Clear filters'),
    createElement('button', { type: 'button', 'data-history': '', onClick: () => navigate('/?q=second') }, 'History'),
    createElement('output', { 'data-search': location.search }),
  );
}

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

describe('list filters kept in the URL', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    vi.useRealTimers();
  });

  async function render(path: string) {
    vi.useFakeTimers();
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(MemoryRouter, { initialEntries: [path] }, createElement(Harness))));
  }

  const input = () => container!.querySelector<HTMLInputElement>('input')!;
  const search = () => container!.querySelector('output')!.getAttribute('data-search');
  const clearButton = () => container!.querySelector<HTMLButtonElement>('button:not([data-history])')!;
  const pass = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };

  it('keeps text typed in the same moment as Clear filters, and sends it once typing pauses', async () => {
    await render('/?q=old&active=true');
    expect(input().value).toBe('old');

    // The click and the next keystroke land in one React batch.
    await act(async () => {
      clearButton().click();
      setInput(input(), 'new');
    });

    expect(input().value).toBe('new');
    await pass(SEARCH_DEBOUNCE_MS);
    expect(search()).toBe('?q=new');
  });

  it('keeps a key pressed when the debounced search reaches the URL', async () => {
    await render('/');
    await act(async () => { setInput(input(), 'ab'); });

    // The debounced commit of "ab" and the keystroke "c" land in one React batch.
    await act(async () => {
      vi.advanceTimersByTime(SEARCH_DEBOUNCE_MS);
      setInput(input(), 'abc');
    });

    expect(input().value).toBe('abc');
    await pass(SEARCH_DEBOUNCE_MS);
    expect(search()).toBe('?q=abc');
  });

  it('still follows a URL changed from outside the search box, such as back or forward', async () => {
    await render('/?q=first');
    // A navigation the search box did not make, as back or forward would.
    await act(async () => { container!.querySelector<HTMLButtonElement>('button[data-history]')!.click(); });
    expect(input().value).toBe('second');
    await pass(SEARCH_DEBOUNCE_MS);
    expect(search()).toBe('?q=second');
  });
});
