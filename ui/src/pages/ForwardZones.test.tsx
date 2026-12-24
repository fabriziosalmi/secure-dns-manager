import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import type { ForwardZone } from '../lib/api';
import { setToken } from '../lib/session';
import { ForwardZones } from './ForwardZones';

const corp = (update: Partial<ForwardZone> = {}): ForwardZone => ({
  name: 'corp.example.', transport: 'plain', forwarders: [{ address: '192.0.2.1:53', server_name: null, path: null, custom_ca: false }],
  dnssec: false, source: 'database', overrides_config_file: false, updated_at: '2026-01-01T00:00:00Z', ...update,
});

describe('the forward zones page', () => {
  let root: Root;
  let container: HTMLDivElement;
  let queryClient: QueryClient;
  let state: { revision: number; items: ForwardZone[]; resolver_enabled: boolean };
  let writes: { method: string; path: string; ifMatch: string | null; body: unknown }[];
  let refuse: { status: number; body: unknown } | null;

  const etag = () => `"forward-zones-revision-${state.revision}"`;
  const reply = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json', ETag: etag() } });

  beforeEach(() => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    state = { revision: 1, items: [corp()], resolver_enabled: true };
    writes = [];
    refuse = null;
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const method = init?.method ?? 'GET';
      if (method !== 'GET') {
        const ifMatch = new Headers(init?.headers).get('If-Match');
        writes.push({ method, path: String(input), ifMatch, body: init?.body ? JSON.parse(String(init.body)) : undefined });
        if (refuse) { const { status, body } = refuse; refuse = null; return reply(status, body); }
        if (ifMatch !== etag()) return reply(412, { error: 'changed', code: 'precondition_failed' });
        state = { ...state, revision: state.revision + 1, items: method === 'DELETE' ? [] : state.items };
      }
      return reply(200, { ...state, applied_revision: state.revision, etag: etag() });
    }));
  });

  afterEach(async () => {
    await act(async () => root.unmount());
    container.remove();
    queryClient.clear();
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  async function waitFor(check: () => boolean, label: string) {
    for (let attempt = 0; attempt < 60; attempt += 1) {
      if (check()) return;
      await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
    }
    throw new Error(`Timed out waiting for ${label}`);
  }
  async function render() {
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root.render(createElement(QueryClientProvider, { client: queryClient },
      createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ForwardZones))))));
    await waitFor(() => Boolean(container.querySelector('[data-forward-zone]')), 'the table');
  }
  const dialog = () => document.body.querySelector<HTMLElement>('[role="dialog"], [role="alertdialog"]');
  const press = async (scope: ParentNode, name: string) => {
    const button = [...scope.querySelectorAll<HTMLButtonElement>('button')].find(item => (item.getAttribute('aria-label') ?? item.textContent)?.trim() === name);
    if (!button) throw new Error(`no button named ${name}`);
    await act(async () => button.click());
  };
  const enter = async (label: string, value: string, position = 0) => {
    const control = [...dialog()!.querySelectorAll('label')].filter(item => item.firstChild?.textContent === label)[position]?.querySelector<HTMLInputElement | HTMLSelectElement>('input, select');
    if (!control) throw new Error(`no field labelled ${label}`);
    const prototype = control instanceof HTMLSelectElement ? HTMLSelectElement.prototype : HTMLInputElement.prototype;
    await act(async () => {
      Object.getOwnPropertyDescriptor(prototype, 'value')!.set!.call(control, value);
      control.dispatchEvent(new Event(control instanceof HTMLSelectElement ? 'change' : 'input', { bubbles: true }));
    });
  };

  it('creates a zone with only the fields its transport uses, pinned to the revision shown', async () => {
    await render();
    await press(container, 'New forward zone');
    await enter('Domain', 'partner.example.');
    await enter('Address', '192.0.2.5');
    await enter('Transport', 'dot');
    await enter('Name in the TLS certificate', 'dns.partner.example');
    await press(dialog()!, 'Add server');
    await enter('Address', '192.0.2.6', 1);
    await press(dialog()!, 'Save');
    await waitFor(() => !dialog(), 'the dialog to close');
    expect(writes).toEqual([{
      method: 'PUT', path: '/api/v1/forward-zones/partner.example', ifMatch: '"forward-zones-revision-1"',
      body: { transport: 'dot', forwarders: [{ address: '192.0.2.5', server_name: 'dns.partner.example' }, { address: '192.0.2.6', server_name: 'dns.partner.example' }], dnssec: true },
    }]);
  });

  it('shows a server error under the field it names and keeps the draft', async () => {
    await render();
    await press(container, 'Edit corp.example.');
    await enter('Address', 'dc1');
    refuse = { status: 400, body: { error: 'bad address', code: 'invalid_forwarder', field: 'forwarders.0.address', params: { forwarder: 1, forwarder_field: 'address' } } };
    await press(dialog()!, 'Save');
    await waitFor(() => Boolean(dialog()?.querySelector('[aria-invalid="true"]')), 'the field error');
    const field = dialog()!.querySelector<HTMLInputElement>('[aria-invalid="true"]')!;
    expect(field.value).toBe('dc1');
    expect(document.getElementById(field.getAttribute('aria-describedby')!)?.textContent).toContain('Server 1');
  });

  it('after another change to the zone, says what it is now and saves only when asked again', async () => {
    await render();
    await press(container, 'Edit corp.example.');
    await enter('Address', '192.0.2.9');
    state = { ...state, revision: 5, items: [corp({ forwarders: [{ address: '192.0.2.7:53', server_name: null, path: null, custom_ca: false }] })] };
    await press(dialog()!, 'Save');
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the conflict');
    expect(dialog()!.querySelector('[role="alert"]')!.textContent).toContain('it now uses 192.0.2.7:53');
    expect(writes).toHaveLength(1);
    await press(dialog()!, 'Save');
    await waitFor(() => !dialog(), 'the dialog to close');
    expect(writes[1]).toMatchObject({ ifMatch: '"forward-zones-revision-5"', body: { forwarders: [{ address: '192.0.2.9' }] } });
  });

  it('deletes a stored zone after a confirmation that names it to the server', async () => {
    state.items = [corp({ overrides_config_file: true })];
    await render();
    await press(container, 'Delete corp.example.');
    expect(dialog()!.textContent).toContain('The configuration-file entry for corp.example. will be in force again.');
    await press(dialog()!, 'Delete');
    await waitFor(() => !dialog(), 'the confirmation to close');
    expect(writes).toEqual([{ method: 'DELETE', path: '/api/v1/forward-zones/corp.example?confirm=corp.example.', ifMatch: '"forward-zones-revision-1"', body: undefined }]);
  });

  it('offers no delete for a configuration-file entry and no write without a resolver', async () => {
    state.items = [corp({ source: 'config_file', updated_at: null })];
    await render();
    const names = () => [...container.querySelectorAll('button')].map(button => button.getAttribute('aria-label') ?? button.textContent?.trim());
    expect(names()).toEqual(['New forward zone', 'Edit corp.example.']);
    state = { ...state, resolver_enabled: false };
    await act(async () => { await queryClient.invalidateQueries(); });
    await waitFor(() => container.textContent!.includes('does not run a resolver'), 'the notice');
    expect(names()).toEqual([]);
  });
});
