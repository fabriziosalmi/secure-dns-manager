import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import App from './App';
import type { CurrentSession, DnsRecord, SignInSession, Zone } from './lib/api';
import { getToken, setToken } from './lib/session';
import { clearSessionExpired } from './lib/sessionState';
import { startSignIn } from './lib/sso';
import { contractServer, zoneEtag, type ContractReply, type ContractServer } from './test/contractServer';

/*
 * Sign-in through the identity provider (SEC-015) in the whole app: leaving
 * and coming back, a second window from an open dialog, what a role shows,
 * and ending sessions. The provider itself is tested against the real server
 * (tests/api_http.rs).
 */

const TOKEN = `rdns_session_${'t'.repeat(43)}`;
const zone = (id: number, name: string): Zone => ({
  id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: 1, soa_refresh: 3600, soa_retry: 900, soa_expire: 604800,
  soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: zoneEtag(id, 1),
});
const record: DnsRecord = { id: 10, zone_id: 1, name: 'www.own.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true };
const admin: CurrentSession = { principal: 'oidc:ada', kind: 'oidc', role: 'admin', zones: [], session_id: 1, expires_at_unix: 2_000_000_000 };
const sessionRow: SignInSession = { id: 7, principal: 'oidc:grace', subject: 'u-7', role: null, zones: [{ zone: 'own.test.', role: 'admin' }], created_at_unix: 1_800_000_000, expires_at_unix: 1_800_003_600, current: false };

const settle = (ms = 10) => act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
async function waitFor(check: () => unknown, label: string) {
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}: ${document.body.textContent}`);
}
const button = (text: string) => [...document.body.querySelectorAll<HTMLButtonElement>('button')].find(item => item.textContent?.trim() === text);
const click = (element: HTMLElement | null | undefined) => act(async () => { element!.click(); });
const page = () => document.body.textContent ?? '';

describe('sign-in through the identity provider', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let api: ContractServer;
  let session: CurrentSession;
  let complete: ContractReply;
  let sessions: SignInSession[];

  beforeEach(() => {
    localStorage.setItem('rdns_locale', 'en');
    session = admin;
    complete = { status: 201, data: { token: TOKEN, session: admin } };
    sessions = [sessionRow];
    api = contractServer({
      zones: [zone(1, 'own.test.'), zone(2, 'read.test.')], records: [record],
      respond: ({ method, path }) => {
        if (path === '/api/v1/auth/methods') return { data: { oidc: { display_name: 'Test ID' } } };
        if (path === '/api/v1/auth/oidc/start') return { data: { authorization_url: 'https://id.example/authorize' } };
        if (path === '/api/v1/auth/oidc/complete') return complete;
        if (path === '/api/v1/auth/session') return method === 'DELETE' ? { status: 204 } : { data: session };
        if (path === '/api/v1/auth/sessions') return { data: { items: sessions, truncated: false } };
        if (path.startsWith('/api/v1/auth/sessions/')) { sessions = []; return { status: 204 }; }
        return path === '/api/v1/health' || path.startsWith('/api/v1/zones') ? undefined : { status: 404, data: { error: 'not found' } };
      },
    }).install();
  });
  afterEach(async () => {
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    clearSessionExpired();
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    window.history.pushState({}, '', '/');
  });

  async function render(path: string) {
    window.history.pushState({}, '', path);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(<App />));
  }
  const calls = (suffix: string) => api.calls.filter(call => call.path === `/api/v1${suffix}`);

  it('leaves with a PKCE challenge, and comes back signed in to the page it left', async () => {
    window.history.pushState({}, '', '/zones/own.test.');
    let left = '';
    await startSignIn(url => { left = url; });
    expect(left).toBe('https://id.example/authorize');
    const started = calls('/auth/oidc/start')[0].body as { state: string; nonce: string; code_challenge: string };
    await render(`/login/callback?code=the-code&state=${started.state}`);
    expect(window.location.pathname + window.location.search).toBe('/zones/own.test.');
    await waitFor(() => button('New record'), 'the zone page');
    const sent = calls('/auth/oidc/complete')[0].body as { code: string; code_verifier: string; nonce: string };
    expect(sent).toMatchObject({ code: 'the-code', nonce: started.nonce });
    const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(sent.code_verifier));
    const digest64 = btoa(String.fromCharCode(...new Uint8Array(digest)));
    expect(digest64.replace(/\+/g, '-').replace(/\//g, '_').replace('=', '')).toBe(started.code_challenge);
    expect(calls('/auth/oidc/complete')).toHaveLength(1);
    expect(getToken()).toBe(TOKEN);
    expect(sessionStorage.getItem('rdns_sso_pending')).toBeNull();
    expect(document.querySelector('[data-signed-in]')?.textContent).toBe('Signed in as ada');
  });

  it('refuses an answer this tab did not ask for, and one the server refuses', async () => {
    await startSignIn(() => undefined);
    await render('/login/callback?code=stolen&state=another');
    await waitFor(() => document.querySelector('[data-sso-error]'), 'the error');
    expect(page()).toContain('did not start in this tab');
    expect(calls('/auth/oidc/complete')).toHaveLength(0);
    expect(window.location.pathname).toBe('/');
    await act(async () => root?.unmount());

    complete = { status: 403, data: { error: 'no role', code: 'sign_in_not_allowed' } };
    await startSignIn(() => undefined);
    const { state } = calls('/auth/oidc/start')[1].body as { state: string };
    await render(`/login/callback?code=c&state=${state}`);
    await waitFor(() => document.querySelector('[data-sso-error]'), 'the refusal');
    expect(page()).toContain('none of your groups has a role');
    expect(getToken()).toBe('');
    await waitFor(() => button('Sign in with Test ID'), 'the provider button');
  });

  it('signs in from an open dialog in a second window and keeps the draft', async () => {
    setToken('old-token');
    let accepted = true;
    const answer = api.fetch.bind(api);
    vi.stubGlobal('fetch', (input: RequestInfo | URL, init?: RequestInit) => !accepted && init?.method === 'PUT'
      ? Promise.resolve(new Response('{"error":"Unauthorized"}', { status: 401 })) : answer(input, init));
    await render('/zones/own.test.');
    await waitFor(() => document.querySelector('[aria-label^="Edit www.own.test."]'), 'the record');
    await click(document.querySelector<HTMLElement>('[aria-label^="Edit www.own.test."]'));
    await waitFor(() => document.querySelector('[role="dialog"]'), 'the dialog');
    accepted = false;
    await click([...document.querySelectorAll<HTMLButtonElement>('[role="dialog"] button')].find(item => item.type === 'submit'));
    await waitFor(() => document.querySelector('[role="dialog"] [data-sso]'), 'the provider button in the dialog');
    const popup = { location: { href: '' }, close: vi.fn() };
    vi.spyOn(window, 'open').mockReturnValue(popup as unknown as Window);
    await click(document.querySelector<HTMLElement>('[role="dialog"] [data-sso]'));
    await waitFor(() => popup.location.href, 'the second window to leave');
    const { state } = calls('/auth/oidc/start')[0].body as { state: string };
    expect(state).toMatch(/^popup\.[A-Za-z0-9_-]{43}$/);
    const channel = new BroadcastChannel(`rdns-sso-${state}`);
    channel.postMessage({ state, code: 'popup-code', error: '' });
    await waitFor(() => document.querySelector('[data-session-renewed]'), 'the renewed session');
    channel.close();
    expect(getToken()).toBe(TOKEN);
    expect(document.querySelector('[role="dialog"]')).not.toBeNull();
  });

  it('the second window hands over the code and keeps nothing', async () => {
    const state = `popup.${'s'.repeat(43)}`;
    const heard = vi.fn();
    const channel = new BroadcastChannel(`rdns-sso-${state}`);
    channel.onmessage = event => heard(event.data);
    const close = vi.spyOn(window, 'close').mockImplementation(() => undefined);
    await render(`/login/callback?code=c1&state=${state}`);
    expect(page()).toContain('you can close this window');
    await waitFor(() => heard.mock.calls.length > 0 && close.mock.calls.length > 0, 'the hand-over');
    channel.close();
    expect(heard).toHaveBeenCalledWith({ state, code: 'c1', error: '' });
    expect(getToken()).toBe('');
    expect(calls('/auth/oidc/complete')).toHaveLength(0);
  });

  it('shows a person limited to zones only what the role allows', async () => {
    setToken(TOKEN);
    session = { ...admin, role: null, zones: [{ zone: 'own.test.', role: 'admin' }, { zone: 'read.test.', role: 'readonly' }] };
    await render('/audit');
    await waitFor(() => document.querySelectorAll('tr[data-zone-name]').length === 2, 'the zones');
    expect(window.location.pathname).toBe('/');
    expect([...document.querySelectorAll('#primary-navigation a')].map(link => link.getAttribute('href'))).toEqual(['/', '/status', '/settings']);
    expect(button('New zone')).toBeUndefined();
    expect(document.querySelector('[aria-label="Delete own.test."]')).not.toBeNull();
    expect(document.querySelector('[aria-label="Delete read.test."]')).toBeNull();
    await click(document.querySelector<HTMLElement>('[aria-label="Open read.test."]'));
    await waitFor(() => button('Export zone'), 'the read-only zone');
    for (const label of ['New record', 'Edit SOA', 'Deactivate zone']) expect(button(label), label).toBeUndefined();
    expect(api.calls.some(call => call.path.startsWith('/api/v1/audit'))).toBe(false);
  });

  it('lists the open sessions, ends one after a confirmation, and signs out on the server', async () => {
    setToken(TOKEN);
    await render('/settings');
    await waitFor(() => document.querySelector('[data-sessions]'), 'the sessions');
    expect(document.querySelector('[data-sessions]')?.textContent).toContain('own.test.: administrator');
    await click(button('End'));
    const dialog = document.querySelector('[role="alertdialog"]');
    expect(dialog?.textContent).toContain('grace must sign in again');
    await click([...dialog!.querySelectorAll('button')].find(item => item.textContent === 'End'));
    await waitFor(() => page().includes('No open session.'), 'the empty list');
    expect(calls('/auth/sessions/7')[0]).toMatchObject({ method: 'DELETE', params: { confirm: '7' } });

    await click(button('Sign out'));
    await waitFor(() => document.querySelector('#api-token'), 'the sign-in page');
    expect(calls('/auth/session').at(-1)).toMatchObject({ method: 'DELETE', token: `Bearer ${TOKEN}` });
    expect(getToken()).toBe('');
  });
});
