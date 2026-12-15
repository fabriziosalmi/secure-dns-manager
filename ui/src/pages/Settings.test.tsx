import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { ThemeProvider } from '../components/ThemeProvider';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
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
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify(capabilities), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })));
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
});
