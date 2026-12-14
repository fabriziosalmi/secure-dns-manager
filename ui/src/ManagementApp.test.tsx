import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { TableDensityProvider } from './components/TableDensityProvider';
import { I18nProvider } from './i18n/I18nProvider';
import { setToken } from './lib/session';
import ManagementApp from './ManagementApp';

const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

describe('management app toasts and dialogs', () => {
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
  });

  it('keeps toasts outside the inert background of an open dialog, and keeps a create failure in the dialog', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    const posts: unknown[] = [];
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const path = new URL(input.toString(), 'http://localhost').pathname;
      if (init?.method === 'POST' && path === '/api/v1/zones') {
        posts.push(JSON.parse(String(init.body)));
        return json({ error: 'zone already exists' }, 409);
      }
      if (path === '/api/v1/health') return json({ status: 'ok' });
      if (path === '/api/v1/zones') return json({ items: [], next_cursor: null });
      throw new Error(`Unexpected request: ${init?.method ?? 'GET'} ${path}`);
    }));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo: false, onLogout: () => {} })))));
    const newZone = () => [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.trim() === 'New zone');
    await waitFor(() => Boolean(newZone()), 'the zones page');

    await act(async () => { newZone()!.click(); });
    const dialog = document.body.querySelector<HTMLElement>('[role="dialog"]');
    expect(dialog).not.toBeNull();
    const region = document.body.querySelector<HTMLElement>('[data-toast-region]');
    expect(region).not.toBeNull();
    // The page behind the dialog is inert; the toast region is not, nor is any of its ancestors.
    expect(container.closest('[inert]')).not.toBeNull();
    expect(region!.closest('[inert]')).toBeNull();

    await act(async () => { toast('Probe notice'); });
    await waitFor(() => Boolean(region!.textContent?.includes('Probe notice')), 'the toast');
    expect([...region!.querySelectorAll('*')].find(element => element.textContent === 'Probe notice')?.closest('[inert]')).toBeNull();

    const field = (label: string) => [...dialog!.querySelectorAll('label')].find(element => element.textContent?.startsWith(label))!.querySelector('input')!;
    await act(async () => {
      setInput(field('Zone name'), 'example.test.');
      setInput(field('MNAME'), 'ns1.example.test.');
      setInput(field('RNAME'), 'hostmaster.example.test.');
    });
    await act(async () => { dialog!.querySelector<HTMLButtonElement>('button[type="submit"]')!.click(); });
    await waitFor(() => Boolean(dialog!.querySelector('[role="alert"]')), 'the in-dialog alert');

    expect(posts).toHaveLength(1);
    expect(dialog!.querySelector('[role="alert"]')?.textContent).toBe('zone already exists');
    expect(field('Zone name').value).toBe('example.test.');
    expect(region!.textContent).not.toContain('zone already exists');
  });
});
