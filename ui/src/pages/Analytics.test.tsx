import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import { Analytics } from './Analytics';

describe('Analytics', () => {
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

  it('explains that runtime statistics require a newer backend when the endpoint returns 404', async () => {
    setToken('test-token');
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('Not Found', { status: 404 })));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    await act(async () => root?.render(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, null, createElement(Analytics)),
    )));
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    expect(container.querySelector('[role="alert"]')?.textContent)
      .toBe('The running server does not expose the runtime statistics endpoint. Update and restart the backend to use this page.');
    expect(container.textContent).not.toContain('Request failed (404)');
  });

  it('renders reconciled cache and UDP counters, boot identity, and surfaces a reset notice when boot_id changes across refreshes', async () => {
    setToken('test-token');
    const firstSnapshot = {
      schema_version: 1,
      boot_id: 'boot-aaaa1111',
      started_at_unix_ms: 1_765_000_000_000,
      sampled_at_unix_ms: 1_765_000_060_000,
      cache: {
        entries: 42,
        max_entries: 1000,
        estimated_bytes: 8192,
        max_estimated_bytes: 1_048_576,
        hits: 317,
        misses: 58,
        insertions: 55,
        rejected_admissions: 2,
        evictions: 4,
      },
      udp: {
        inflight_rejections: 3,
        resolution_timeouts: 1,
        inflight_limit: 2048,
      },
    };
    const restartedSnapshot = {
      ...firstSnapshot,
      boot_id: 'boot-bbbb2222',
      started_at_unix_ms: 1_765_000_120_000,
      sampled_at_unix_ms: 1_765_000_125_000,
      cache: { ...firstSnapshot.cache, entries: 1, hits: 0, misses: 1, insertions: 1, rejected_admissions: 0, evictions: 0 },
      udp: { ...firstSnapshot.udp, inflight_rejections: 0, resolution_timeouts: 0 },
    };
    let call = 0;
    vi.stubGlobal('fetch', vi.fn().mockImplementation(() => {
      call += 1;
      const body = call === 1 ? firstSnapshot : restartedSnapshot;
      return Promise.resolve(new Response(JSON.stringify(body), {
        status: 200,
        headers: { 'Content-Type': 'application/json' },
      }));
    }));

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    await act(async () => root?.render(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, null, createElement(Analytics)),
    )));
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    expect(container.querySelector('[data-runtime-boot-id]')?.textContent).toContain('boot-aaaa1111');
    expect(container.querySelector('[data-runtime-started-at]')?.textContent).toBeTruthy();
    expect(container.querySelector('[data-runtime-reset-notice]')).toBeNull();
    expect(container.textContent).toContain('42 / 1,000');
    expect(container.textContent).toContain('317');
    expect(container.textContent).toContain('58');
    expect(container.textContent).toContain('2,048');

    const refreshBtn = [...container.querySelectorAll('button')].find(b => b.textContent?.includes('Refresh'));
    expect(refreshBtn).toBeTruthy();
    await act(async () => { refreshBtn?.click(); });
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    expect(container.querySelector('[data-runtime-boot-id]')?.textContent).toContain('boot-bbbb2222');
    expect(container.querySelector('[data-runtime-reset-notice]')?.textContent).toContain('restarted');
  });

  it('submits cache flush and local DNS diagnostics queries through the API', async () => {
    setToken('test-token');
    const fetchMock = vi.fn().mockImplementation((input: string | URL, init?: RequestInit) => {
      const url = String(input);
      if (url.endsWith('/stats') || url.endsWith('/runtime/stats')) {
        return Promise.resolve(new Response(JSON.stringify({
          schema_version: 1,
          boot_id: 'boot-diag',
          started_at_unix_ms: 1_765_000_000_000,
          sampled_at_unix_ms: 1_765_000_060_000,
          cache: { entries: 10, max_entries: 1000, estimated_bytes: 1024, max_estimated_bytes: 1_048_576, hits: 5, misses: 1, insertions: 10, rejected_admissions: 0, evictions: 0 },
          udp: { inflight_rejections: 0, resolution_timeouts: 0, inflight_limit: 2048 },
        }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }
      if (url.endsWith('/cache/flush') && init?.method === 'POST') {
        return Promise.resolve(new Response(JSON.stringify({
          scope: 'all',
          name: null,
          entries_before: 10,
          entries_after: 0,
          flushed_entries: 10,
        }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }
      if (url.endsWith('/diagnostics/query') && init?.method === 'POST') {
        return Promise.resolve(new Response(JSON.stringify({
          name: 'www.example.com.',
          rtype: 'A',
          rcode: 'NOERROR',
          authoritative: true,
          authenticated_data: false,
          truncated: false,
          recursion_available: false,
          duration_ms: 1,
          answers: [{ name: 'www.example.com.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.42' }],
          authority: [],
          additional: [],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
      }
      return Promise.resolve(new Response('Not Found', { status: 404 }));
    });
    vi.stubGlobal('fetch', fetchMock);

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });

    await act(async () => root?.render(createElement(QueryClientProvider, { client },
      createElement(I18nProvider, null, createElement(Analytics)),
    )));
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    const flushForm = container.querySelector('[data-cache-flush-form]') as HTMLFormElement;
    await act(async () => {
      flushForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));
    expect(container.querySelector('[data-cache-flush-result]')?.textContent).toContain('removed 10 entries');

    const diagInput = container.querySelector('#diag-query-name') as HTMLInputElement;
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')?.set;
    await act(async () => {
      setter?.call(diagInput, 'www.example.com');
      diagInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const diagForm = container.querySelector('[data-diag-query-form]') as HTMLFormElement;
    await act(async () => {
      diagForm.dispatchEvent(new Event('submit', { bubbles: true, cancelable: true }));
    });
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));
    expect(container.querySelector('[data-diag-result]')?.textContent).toContain('NOERROR');
    expect(container.querySelector('[data-diag-result]')?.textContent).toContain('192.0.2.42');
  });
});
