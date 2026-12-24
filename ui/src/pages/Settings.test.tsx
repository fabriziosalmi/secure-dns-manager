import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../components/ThemeProvider';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import type { SettingsDocument } from '../lib/api';
import { Settings } from './Settings';

function settingsTree() {
  return createElement(QueryClientProvider, { client: new QueryClient() },
    createElement(ThemeProvider, null,
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null, createElement(Settings)),
      ),
    ),
  );
}

describe('global settings', () => {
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
    document.documentElement.classList.remove('dark');
  });

  it('follows the system by default and applies explicit themes through semantic theme state', async () => {
    let systemThemeChanged: (() => void) | undefined;
    let systemIsDark = true;
    const mediaQuery = {
      get matches() { return systemIsDark; },
      addEventListener: (_name: string, listener: () => void) => { systemThemeChanged = listener; },
      removeEventListener: () => {},
    } as unknown as MediaQueryList;
    Object.defineProperty(window, 'matchMedia', { configurable: true, value: () => mediaQuery });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    const themeSelect = container.querySelector('#theme-setting') as HTMLSelectElement;
    expect(themeSelect.value).toBe('auto');
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    await act(async () => { systemIsDark = false; systemThemeChanged?.(); });
    expect(document.documentElement.classList.contains('dark')).toBe(false);
    await act(async () => {
      themeSelect.value = 'dark';
      themeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(document.documentElement.classList.contains('dark')).toBe(true);
    expect(localStorage.getItem('rdns_theme')).toBe('dark');
  });

  it('migrates the previous theme preference into the app-scoped key', async () => {
    localStorage.setItem('theme', 'light');
    Object.defineProperty(window, 'matchMedia', { configurable: true, value: () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }) });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    expect((container.querySelector('#theme-setting') as HTMLSelectElement).value).toBe('light');
    expect(localStorage.getItem('rdns_theme')).toBe('light');
    expect(localStorage.getItem('theme')).toBe('light');
  });

  it('prefers the current theme setting when a stale legacy value exists', async () => {
    localStorage.setItem('rdns_theme', 'light');
    localStorage.setItem('theme', 'dark');
    Object.defineProperty(window, 'matchMedia', { configurable: true, value: () => ({ matches: true, addEventListener: () => {}, removeEventListener: () => {} }) });
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    expect((container.querySelector('#theme-setting') as HTMLSelectElement).value).toBe('light');
    expect(document.documentElement.classList.contains('dark')).toBe(false);
  });

  it('persists table density as a browser-local preference', async () => {
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    const densitySelect = container.querySelector('#table-density-setting') as HTMLSelectElement;
    expect(densitySelect.value).toBe('comfortable');
    await act(async () => {
      densitySelect.value = 'compact';
      densitySelect.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(localStorage.getItem('rdns_table_density')).toBe('compact');
  });

  it('renders effective transport limits from the authenticated capability payload in both locales', async () => {
    setToken('test-token');
    const capabilities = {
      schema_version: 1,
      server_version: '1.0.0',
      api_schema_version: 'v1',
      mode: 'both',
      transports: {
        udp: {
          listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] },
          upstream: { implementation: 'implemented', state: 'enabled' },
          limits: { udp_max_inflight: 4096, query_timeout_ms: 3000 },
        },
        tcp: {
          listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] },
          upstream: { implementation: 'implemented', state: 'enabled' },
          limits: { process_stream_connections: 768, listener_connections: 512, idle_timeout_seconds: 10, frame_read_timeout_seconds: 5 },
        },
        dot: {
          listener: { implementation: 'partially_supported', state: 'disabled' },
          upstream: { implementation: 'unsupported', state: 'disabled' },
          limits: { process_stream_connections: 768, listener_connections: 256, handshake_timeout_seconds: 5 },
        },
        doh: {
          listener: { implementation: 'unsupported', state: 'disabled' },
          upstream: { implementation: 'unsupported', state: 'disabled' },
        },
        doq: {
          listener: { implementation: 'unsupported', state: 'disabled' },
          upstream: { implementation: 'unsupported', state: 'disabled' },
        },
      },
    };
    vi.stubGlobal('fetch', vi.fn().mockImplementation(() => Promise.resolve(new Response(JSON.stringify(capabilities), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    }))));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));

    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));
    expect(container.textContent).toContain('4096');
    expect(container.textContent).toContain('Concurrent UDP queries');
    expect(container.textContent).toContain('Listener connections');
    expect(container.textContent).toContain('TLS handshake timeout (s)');
    expect(Array.from(container.querySelectorAll('tbody tr')).map(row => row.querySelector('th')?.textContent))
      .toEqual(['udp', 'tcp', 'dot', 'doh', 'doq']);
    const localeSelect = container.querySelector('#locale-setting') as HTMLSelectElement;
    await act(async () => {
      localeSelect.value = 'it';
      localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(container.textContent).toContain('Limiti effettivi');
    expect(container.textContent).toContain('Query UDP simultanee');
    expect(container.textContent).toContain('Timeout handshake TLS (s)');
  });

  it('keeps theme, locale, and density browser-local with zero server write calls and labels server capabilities read-only (UI-010)', async () => {
    setToken('test-token');
    const fetchMock = vi.fn().mockResolvedValue(new Response(JSON.stringify({
      schema_version: 1,
      server_version: '1.19.0',
      api_schema_version: 'v1',
      mode: 'both',
      transports: {
        udp: { listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] }, upstream: { implementation: 'implemented', state: 'enabled' } },
        tcp: { listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] }, upstream: { implementation: 'implemented', state: 'enabled' } },
        dot: { listener: { implementation: 'partially_supported', state: 'disabled' }, upstream: { implementation: 'unsupported', state: 'disabled' } },
        doh: { listener: { implementation: 'unsupported', state: 'disabled' }, upstream: { implementation: 'unsupported', state: 'disabled' } },
        doq: { listener: { implementation: 'unsupported', state: 'disabled' }, upstream: { implementation: 'unsupported', state: 'disabled' } },
      },
    }), { status: 200, headers: { 'Content-Type': 'application/json' } }));
    vi.stubGlobal('fetch', fetchMock);
    localStorage.setItem('rdns_locale', 'en');
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    await act(async () => new Promise(resolve => setTimeout(resolve, 0)));

    const boundary = container.querySelector('[data-server-settings-boundary]');
    expect(boundary?.textContent).toContain('Read-only');
    expect(boundary?.textContent).toContain('restart');

    const callsBefore = fetchMock.mock.calls.length;
    const themeSelect = container.querySelector('#theme-setting') as HTMLSelectElement;
    const localeSelect = container.querySelector('#locale-setting') as HTMLSelectElement;
    const densitySelect = container.querySelector('#table-density-setting') as HTMLSelectElement;
    await act(async () => {
      themeSelect.value = 'dark';
      themeSelect.dispatchEvent(new Event('change', { bubbles: true }));
      densitySelect.value = 'compact';
      densitySelect.dispatchEvent(new Event('change', { bubbles: true }));
      localeSelect.value = 'it';
      localeSelect.dispatchEvent(new Event('change', { bubbles: true }));
    });
    expect(localStorage.getItem('rdns_theme')).toBe('dark');
    expect(localStorage.getItem('rdns_table_density')).toBe('compact');
    expect(localStorage.getItem('rdns_locale')).toBe('it');
    expect(container.querySelector('[data-server-settings-boundary]')?.textContent).toContain('sola lettura');
    expect(fetchMock.mock.calls.length).toBe(callsBefore);
    const writeCalls = fetchMock.mock.calls.filter(([, init]) => {
      const method = (init?.method ?? 'GET').toUpperCase();
      return method !== 'GET' && method !== 'HEAD';
    });
    expect(writeCalls).toEqual([]);
  });

  it('renders global server settings, updates a runtime integer setting, and rotates/clears a secret without exposing raw values (MGMT-018, MGMT-028, SEC-011)', async () => {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    const capabilities = {
      schema_version: 1, server_version: '1.22.0', api_schema_version: 'v1', mode: 'both',
      transports: {
        udp: { listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] }, upstream: { implementation: 'implemented', state: 'enabled' } },
      },
    };
    let currentSettings: SettingsDocument = {
      schema_version: 1,
      revision: 1,
      etag: '"settings-revision-1"',
      precedence: ['env', 'database', 'config_file', 'default'],
      items: [
        {
          key: 'cache.max_ttl', category: 'cache', value_type: 'integer', units: 'seconds',
          min: 60, max: 604800, default_value: 86400, effective_value: 86400, effective_source: 'default',
          mutability: 'runtime', reload_behavior: 'immediate', is_secret: false, configured: true,
          updated_at: null, description: 'Upper TTL ceiling.',
        },
        {
          key: 'notifications.webhook_secret', category: 'secrets', value_type: 'secret', units: null,
          min: null, max: null, default_value: null, effective_value: null, effective_source: 'default',
          mutability: 'runtime', reload_behavior: 'immediate', is_secret: true, configured: false,
          updated_at: null, description: 'Webhook signing secret.',
        },
      ],
    };
    const patchPayloads: Array<{ body: unknown; ifMatch: string | null }> = [];
    vi.stubGlobal('fetch', vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.endsWith('/capabilities')) {
        return new Response(JSON.stringify(capabilities), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (url.endsWith('/settings') && (!init?.method || init.method === 'GET')) {
        return new Response(JSON.stringify(currentSettings), { status: 200, headers: { 'Content-Type': 'application/json', ETag: currentSettings.etag } });
      }
      if (url.endsWith('/settings') && init?.method === 'PATCH') {
        const headers = new Headers(init.headers);
        const parsed = JSON.parse(String(init.body)) as { settings: Record<string, unknown> };
        patchPayloads.push({ body: parsed, ifMatch: headers.get('If-Match') });
        if (typeof parsed.settings['cache.max_ttl'] === 'number') {
          currentSettings = {
            ...currentSettings,
            revision: currentSettings.revision + 1,
            etag: `"settings-revision-${currentSettings.revision + 1}"`,
            items: currentSettings.items.map(item => item.key === 'cache.max_ttl'
              ? { ...item, effective_value: parsed.settings['cache.max_ttl'], effective_source: 'database' }
              : item),
          };
        }
        const secretOp = parsed.settings['notifications.webhook_secret'] as { action?: string } | undefined;
        if (secretOp?.action === 'rotate') {
          currentSettings = {
            ...currentSettings,
            revision: currentSettings.revision + 1,
            etag: `"settings-revision-${currentSettings.revision + 1}"`,
            items: currentSettings.items.map(item => item.key === 'notifications.webhook_secret'
              ? { ...item, configured: true, effective_value: null, effective_source: 'database' }
              : item),
          };
        }
        return new Response(JSON.stringify(currentSettings), { status: 200, headers: { 'Content-Type': 'application/json', ETag: currentSettings.etag } });
      }
      throw new Error(`Unexpected request: ${url}`);
    }));

    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(settingsTree()));
    await act(async () => new Promise(resolve => setTimeout(resolve, 20)));

    expect(container.querySelector('[data-setting-key="cache.max_ttl"]')).not.toBeNull();
    const ttlInput = container.querySelector<HTMLInputElement>('[data-setting-key="cache.max_ttl"] input[type="number"]')!;
    const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!;
    await act(async () => {
      setter.call(ttlInput, '7200');
      ttlInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const saveBtn = container.querySelector<HTMLButtonElement>('[data-setting-key="cache.max_ttl"] button')!;
    await act(async () => saveBtn.click());
    await act(async () => new Promise(resolve => setTimeout(resolve, 20)));

    expect(patchPayloads[0]).toEqual({
      body: { settings: { 'cache.max_ttl': 7200 } },
      ifMatch: '"settings-revision-1"',
    });

    const secretInput = container.querySelector<HTMLInputElement>('[data-setting-key="notifications.webhook_secret"] input[type="password"]')!;
    const secretVal = 'super-secret-ui-rotation-2026';
    await act(async () => {
      setter.call(secretInput, secretVal);
      secretInput.dispatchEvent(new Event('input', { bubbles: true }));
    });
    const rotateBtn = container.querySelector<HTMLButtonElement>('[data-setting-key="notifications.webhook_secret"] button')!;
    await act(async () => rotateBtn.click());
    await act(async () => new Promise(resolve => setTimeout(resolve, 20)));

    expect(patchPayloads[1]).toEqual({
      body: { settings: { 'notifications.webhook_secret': { action: 'rotate', value: secretVal } } },
      ifMatch: '"settings-revision-2"',
    });
    // SEC-011: raw secret must NEVER appear in the rendered DOM or remain in the input.
    expect(container.textContent).not.toContain(secretVal);
    expect(secretInput.value).toBe('');
    expect(container.querySelector('[data-setting-key="notifications.webhook_secret"]')?.textContent).toContain('Configured');
  });
});
