import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import { Audit } from './Audit';

function jsonResponse(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { 'Content-Type': 'application/json' },
  });
}

describe('Audit', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  async function renderAudit() {
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    await act(async () => root?.render(
      createElement(QueryClientProvider, { client },
        createElement(I18nProvider, null, createElement(Audit)),
      ),
    ));
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));
  }

  it('renders audit rows, applies server-side filters and loads next page via cursor', async () => {
    setToken('test-token');
    const fetchMock = vi.fn().mockImplementation((input: string) => {
      if (input.includes('cursor=10')) {
        return Promise.resolve(jsonResponse({
          items: [{
            id: 9,
            occurred_at: '2026-12-14T10:00:00.000000Z',
            request_id: 'req-older',
            actor: 'primary-admin',
            actor_role: 'admin',
            action: 'zone.create',
            outcome: 'committed',
            resource_type: 'zone',
            resource_name: 'example.test.',
            zone_name: 'example.test.',
            zone_revision: 1,
            detail: { zone_id: 1 },
          }],
          next_cursor: null,
        }));
      }
      return Promise.resolve(jsonResponse({
        items: [{
          id: 10,
          occurred_at: '2026-12-14T10:01:00.000000Z',
          request_id: 'req-newest',
          actor: 'primary-admin',
          actor_role: 'admin',
          action: 'record.create',
          outcome: 'committed',
          resource_type: 'record',
          resource_name: 'www.example.test.',
          zone_name: 'example.test.',
          zone_revision: 2,
          detail: { record_id: 5 },
        }, {
          id: 11,
          occurred_at: '2026-12-14T10:02:00.000000Z',
          request_id: 'req-denied',
          actor: 'auditor-ro',
          actor_role: 'readonly',
          action: 'auth.denied',
          outcome: 'denied',
          resource_type: 'api',
          resource_name: 'POST /api/v1/zones',
          zone_name: '',
          zone_revision: null,
          detail: { method: 'POST', path: '/api/v1/zones', reason: 'forbidden_role' },
        }],
        next_cursor: '10',
      }));
    });
    vi.stubGlobal('fetch', fetchMock);

    await renderAudit();

    expect(container?.querySelectorAll('[data-audit-row]').length).toBe(2);
    expect(container?.textContent).toContain('record.create');
    expect(container?.textContent).toContain('Committed');
    expect(container?.textContent).toContain('Denied');
    expect(container?.textContent).toContain('req-newest');
    expect(container?.textContent).toContain('req-denied');

    // Load more via keyset cursor.
    const loadMore = [...(container?.querySelectorAll('button') ?? [])].find(b => b.textContent?.includes('Load more'));
    expect(loadMore).toBeTruthy();
    await act(async () => { loadMore?.click(); });
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining('/api/v1/audit?limit=50&cursor=10'), expect.any(Object));
    expect(container?.querySelectorAll('[data-audit-row]').length).toBe(3);
    expect(container?.textContent).toContain('req-older');

    // Apply server-side zone filter.
    const zoneInput = container?.querySelector<HTMLInputElement>('input[name="zone"]');
    expect(zoneInput).toBeTruthy();
    await act(async () => {
      const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
      setter?.call(zoneInput, 'example.test.');
      zoneInput?.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const form = container?.querySelector('form');
    await act(async () => { form?.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true })); });
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    expect(fetchMock).toHaveBeenCalledWith(expect.stringContaining('zone=example.test.'), expect.any(Object));
  });
});
