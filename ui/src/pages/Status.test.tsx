import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { DEMO_HEALTH_WARNING } from '../lib/demoData';
import { HEALTH_REFETCH_INTERVAL_MS } from '../lib/serverStatus';
import { setDemoMode, setToken } from '../lib/session';
import ManagementApp from '../ManagementApp';

// Response shapes from src/api/health.rs (health_payload, unavailable_payload) and src/api/capabilities.rs (payload).
const healthy = (warnings: string[] = []) => ({ status: 'ok', process: 'ok', database: 'ok', listeners: 'ok', warnings });
const databaseDown = (warnings: string[] = []) => ({ status: 'unavailable', process: 'ok', database: 'unavailable', listeners: 'ok', warnings });
const listenersDown = (warnings: string[] = []) => ({ status: 'unavailable', process: 'ok', database: 'ok', listeners: 'unavailable', warnings });

// Values no real server reports, so a page that hardcodes any of them fails.
const CAPABILITIES = {
  schema_version: 77,
  server_version: '9.8.7-status-probe',
  api_schema_version: 'v42',
  mode: 'resolver',
  transports: {
    udp: {
      listener: { implementation: 'implemented', state: 'enabled', addresses: ['198.51.100.7:5353'] },
      upstream: { implementation: 'implemented', state: 'disabled' },
      limits: { udp_max_inflight: 31337, query_timeout_ms: 4321 },
    },
    tcp: {
      listener: { implementation: 'implemented', state: 'disabled', addresses: [] },
      upstream: { implementation: 'implemented', state: 'disabled' },
    },
  },
};

// Two warnings with characters a renderer could mangle.
const WARNINGS = ['Recursive DNS is open to all IPv4 sources', 'Probe <warning> & "quoted" text 7f3a'];

const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

function stubServer(health: () => { body: unknown; status?: number }) {
  const counts: Record<string, number> = {};
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(input.toString(), 'http://localhost').pathname;
    counts[path] = (counts[path] ?? 0) + 1;
    if (path === '/api/v1/health') {
      const reply = health();
      return json(reply.body, reply.status ?? 200);
    }
    if (path === '/api/v1/capabilities') return json(CAPABILITIES);
    if (path === '/api/v1/zones') return json({ items: [], next_cursor: null });
    throw new Error(`Unexpected request: ${init?.method ?? 'GET'} ${path}`);
  });
  vi.stubGlobal('fetch', fetchMock);
  return { counts, fetchMock };
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 100; attempt += 1) {
    if (check()) return;
    await act(async () => { await new Promise(resolve => setTimeout(resolve, 10)); });
  }
  throw new Error(`Timed out waiting for ${label}`);
}

describe('server status page and shell warning indicator', () => {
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

  async function renderAt(path: string, { demo = false } = {}) {
    if (!demo) setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    window.history.pushState({}, '', path);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(ManagementApp, { demo, onLogout: () => {} })))));
  }

  const statusPage = () => container!.querySelector('main');
  const item = (id: string) => container!.querySelector<HTMLElement>(`[data-status-item="${id}"]`);
  const itemText = (id: string) => item(id)?.querySelector('[data-status-text]')?.textContent;
  const banner = () => container!.querySelector<HTMLElement>('[data-health-warnings]');
  const pageWarnings = () => [...container!.querySelectorAll('[data-status-warnings] li')].map(element => element.textContent);
  const fact = (id: string) => container!.querySelector(`[data-capability="${id}"] dd`)?.textContent;
  const navigate = async (name: string) => {
    const link = [...container!.querySelectorAll<HTMLAnchorElement>('nav a')].find(anchor => anchor.textContent?.trim() === name);
    await act(async () => { link!.click(); });
  };

  it('shows every health warning verbatim on the status page and in the shell on other pages', async () => {
    stubServer(() => ({ body: healthy(WARNINGS) }));
    await renderAt('/status');
    await waitFor(() => pageWarnings().length > 0, 'the warnings on the status page');

    expect(pageWarnings()).toEqual(WARNINGS);
    expect([...banner()!.querySelectorAll('li')].map(element => element.textContent)).toEqual(WARNINGS);
    expect(banner()!.getAttribute('aria-label')).toBe('Health warnings from the server (2)');
    // Announced through a polite live region that stays mounted, never role=alert.
    expect(banner()!.closest('[aria-live="polite"]')).not.toBeNull();
    expect(banner()!.closest('[role="alert"]')).toBeNull();
    expect(banner()!.querySelector('button')).toBeNull();
    const link = banner()!.querySelector('a');
    expect(link?.getAttribute('href')).toBe('/status');

    await navigate('DNS zones');
    await waitFor(() => container!.textContent!.includes('There are no zones yet.'), 'the zones page');
    expect(container!.querySelector('[data-status-warnings]')).toBeNull();
    expect([...banner()!.querySelectorAll('li')].map(element => element.textContent)).toEqual(WARNINGS);
  });

  it('shows no shell indicator when health reports no warnings', async () => {
    stubServer(() => ({ body: healthy([]) }));
    await renderAt('/status');
    await waitFor(() => itemText('process') === 'Ready', 'the readiness items');
    expect(banner()).toBeNull();
    expect(container!.querySelector('[data-status-warnings]')).toBeNull();
    expect(statusPage()!.textContent).toContain('The server reports no warnings.');
  });

  it('renders a 503 with the database down as a degraded reading with process and database as separate items', async () => {
    stubServer(() => ({ body: databaseDown(['Recursive DNS is open to all IPv6 sources']), status: 503 }));
    await renderAt('/status');
    await waitFor(() => itemText('database') !== undefined && itemText('database') !== 'Unknown', 'the database item');

    expect(container!.querySelector('h1')?.textContent).toBe('Server status');
    expect(itemText('process')).toBe('Ready');
    expect(item('process')!.querySelector('[data-server-value]')?.textContent).toBe('ok');
    expect(itemText('database')).toBe('Unavailable');
    expect(item('database')!.querySelector('[data-server-value]')?.textContent).toBe('unavailable');
    expect(container!.querySelector('[data-health-degraded]')?.textContent).toBe('Degraded: the server answered HTTP 503 with status "unavailable".');
    expect(container!.querySelector('[role="alert"]')).toBeNull();
    expect(pageWarnings()).toEqual(['Recursive DNS is open to all IPv6 sources']);
    expect(container!.textContent).toContain('API reachable, database unavailable');
  });

  it('renders capability fields from the response, not from constants', async () => {
    stubServer(() => ({ body: healthy() }));
    await renderAt('/status');
    await waitFor(() => fact('server_version') !== undefined, 'the capabilities');

    expect(fact('server_version')).toBe('9.8.7-status-probe');
    expect(fact('api_schema_version')).toBe('v42');
    // UX-12: the mode, state and implementation enums read as words.
    expect(fact('mode')).toBe('Recursive resolver');
    expect(fact('schema_version')).toBe('77');
    const rows = [...container!.querySelectorAll('tbody tr')];
    expect(rows.map(row => row.querySelector('th')?.textContent)).toEqual(['udp', 'tcp']);
    expect(rows[0].textContent).toContain('In use (implemented) · 198.51.100.7:5353');
    expect(rows[0].textContent).toContain('31337');
    expect(rows[0].textContent).toContain('4321');
    expect(rows[1].textContent).toContain('Not in use (implemented)');
  });

  it('reports listener readiness from REST health and falls back to Not reported when omitted', async () => {
    stubServer(() => ({ body: healthy() }));
    await renderAt('/status');
    await waitFor(() => itemText('process') === 'Ready', 'the readiness items');
    expect(itemText('listeners')).toBe('Ready');
    expect(item('listeners')!.getAttribute('data-state')).toBe('ready');
    expect(item('listeners')!.querySelector('[data-server-value]')?.textContent).toBe('ok');
  });

  it('shows listeners as unavailable when health reports listener failure', async () => {
    stubServer(() => ({ body: listenersDown(), status: 503 }));
    await renderAt('/status');
    await waitFor(() => itemText('listeners') === 'Unavailable', 'the unavailable listeners item');
    expect(itemText('process')).toBe('Ready');
    expect(itemText('database')).toBe('Ready');
    expect(item('listeners')!.getAttribute('data-state')).toBe('unavailable');
    expect(item('listeners')!.querySelector('[data-server-value]')?.textContent).toBe('unavailable');
  });

  it('says listener readiness is not reported when an older server omits the field', async () => {
    stubServer(() => ({ body: { status: 'ok', process: 'ok', database: 'ok', warnings: [] } }));
    await renderAt('/status');
    await waitFor(() => itemText('process') === 'Ready', 'the readiness items');
    expect(itemText('listeners')).toBe('Not reported');
    expect(item('listeners')!.getAttribute('data-state')).toBe('not-reported');
    expect(item('listeners')!.textContent).toContain('This server does not report listener readiness');
  });

  it('refetches health and capabilities when Refresh is pressed', async () => {
    let reads = 0;
    const { counts } = stubServer(() => {
      reads += 1;
      return { body: healthy([`read ${reads}`]) };
    });
    await renderAt('/status');
    await waitFor(() => pageWarnings()[0] === 'read 1' && fact('server_version') !== undefined, 'the first reading');
    const before = { health: counts['/api/v1/health'], capabilities: counts['/api/v1/capabilities'] };
    expect(before).toEqual({ health: 1, capabilities: 1 });
    expect(container!.querySelector('time')?.textContent).toMatch(/^Last read: /);

    const refresh = [...container!.querySelectorAll('button')].find(button => button.textContent?.trim() === 'Refresh')!;
    await act(async () => { refresh.click(); });
    await waitFor(() => pageWarnings()[0] === 'read 2', 'the second reading');

    expect(counts['/api/v1/health']).toBe(2);
    expect(counts['/api/v1/capabilities']).toBe(2);
    expect([...banner()!.querySelectorAll('li')].map(element => element.textContent)).toEqual(['read 2']);
  });

  it('re-reads health in the background, so a warning that appears later reaches the shell on any page without a click', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      let reads = 0;
      const { counts } = stubServer(() => {
        reads += 1;
        return { body: healthy(reads === 1 ? [] : ['Recursive DNS is open to all IPv4 sources']) };
      });
      await renderAt('/');
      await waitFor(() => counts['/api/v1/health'] === 1 && container!.textContent!.includes('There are no zones yet.'), 'the first health read');
      expect(banner()).toBeNull();

      await act(async () => { await vi.advanceTimersByTimeAsync(HEALTH_REFETCH_INTERVAL_MS); });
      await waitFor(() => banner() !== null, 'the warning from the background read');

      expect(counts['/api/v1/health']).toBe(2);
      expect([...banner()!.querySelectorAll('li')].map(element => element.textContent)).toEqual(['Recursive DNS is open to all IPv4 sources']);
    } finally {
      vi.useRealTimers();
    }
  });

  it('renders the demo warning on the status page and in the shell without calling the server', async () => {
    const { fetchMock } = stubServer(() => ({ body: healthy() }));
    setDemoMode(true);
    await renderAt('/status', { demo: true });
    await waitFor(() => pageWarnings().length > 0, 'the demo warning');

    expect(pageWarnings()).toEqual([DEMO_HEALTH_WARNING]);
    expect([...banner()!.querySelectorAll('li')].map(element => element.textContent)).toEqual([DEMO_HEALTH_WARNING]);
    expect(itemText('process')).toBe('Ready');
    expect(itemText('database')).toBe('Ready');
    expect(fact('server_version')).toBe('demo');
    expect(fetchMock).not.toHaveBeenCalled();
  });

  it('surfaces a degraded RPZ reload failure without marking process or database unavailable', async () => {
    stubServer(() => ({
      body: {
        ...healthy(),
        rpz: {
          status: 'degraded',
          last_reload_ok_at_unix_ms: 1_800_000_000_000,
          last_reload_error: 'policy.rpz: syntax error on line 4',
          last_reload_error_at_unix_ms: 1_800_000_005_000,
        },
      },
    }));
    await renderAt('/status');
    await waitFor(() => container!.querySelector('[data-rpz-degraded]') !== null, 'the RPZ degraded notice');

    expect(itemText('process')).toBe('Ready');
    expect(itemText('database')).toBe('Ready');
    expect(container!.querySelector('[data-rpz-degraded]')?.textContent).toContain('policy.rpz: syntax error on line 4');
  });
});
