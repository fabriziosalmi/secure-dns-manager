import { act } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import toast from 'react-hot-toast';
import App from './App';
import type { DnsRecord, Zone } from './lib/api';
import { getToken, setToken } from './lib/session';
import { contractServer, zoneEtag, type ContractServer } from './test/contractServer';

/*
 * The whole app, signed in or not (UI-001, UI-003, UI-006): where focus starts
 * after sign-in, and what a token the server rejects does to the page and to
 * an unsaved draft. Writes are never resent on their own, and each one is
 * pinned to the version its dialog showed (MGMT-024): the server here keeps
 * the precondition contract (test/contractServer), as the real one does.
 */

const OLD_TOKEN = 'old-token-0123456789abcdef0123456789abcdef';
const NEW_TOKEN = 'new-token-0123456789abcdef0123456789abcdef';
const REV1 = zoneEtag(1, 1);
const REV2 = zoneEtag(1, 2);
const zone: Zone = {
  id: 1, name: 'example.test.', soa_mname: 'ns1.example.test.', soa_rname: 'hostmaster.example.test.', soa_serial: 2026110301,
  soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: REV1,
};
const www: DnsRecord = { id: 10, zone_id: 1, name: 'www.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true };

async function settle(ms = 10) {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 150; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}`);
}

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

const dialog = () => document.body.querySelector<HTMLElement>('[role="dialog"]');
const buttonIn = (scope: ParentNode | null | undefined, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
const labelledInput = (scope: ParentNode | null, label: string) => [...(scope?.querySelectorAll('label') ?? [])].find(element => element.textContent?.startsWith(label))?.querySelector('input') ?? null;
const loginScreen = () => document.body.querySelector('#api-token');

describe('the app around sign-in and a rejected token', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let api: ContractServer;

  afterEach(async () => {
    await act(async () => { toast.remove(); });
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
    window.history.pushState({}, '', '/');
  });

  async function render(path: string, server: ContractServer) {
    localStorage.setItem('rdns_locale', 'en');
    window.history.pushState({}, '', path);
    api = server.install();
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(<App />));
  }

  /** The management API with one zone and one record, accepting only the token `accepted()` names. */
  const server = (accepted: () => string) => contractServer({
    zones: [zone], records: [www], token: accepted,
    // Anything else the shell asks for does not exist here.
    respond: request => request.path === '/api/v1/health' || request.path.startsWith('/api/v1/zones') ? undefined : { status: 404, data: { error: 'not found' } },
  });
  const puts = () => api.calls.filter(call => call.method === 'PUT');

  it('after sign-in, focuses the main heading of the page', async () => {
    await render('/', server(() => NEW_TOKEN));
    await waitFor(() => Boolean(loginScreen()), 'the sign-in screen');
    await act(async () => { setInput(loginScreen() as HTMLInputElement, NEW_TOKEN); });
    await act(async () => { buttonIn(document.body, 'Sign in')!.click(); });
    await waitFor(() => document.body.querySelector('h1')?.textContent === 'DNS zones', 'the zones page');
    await waitFor(() => document.activeElement === document.body.querySelector('h1'), 'focus on the heading');

    expect(document.activeElement?.textContent).toBe('DNS zones');
  });

  it('when a read is refused with 401, shows the sign-in screen saying the session expired', async () => {
    setToken(OLD_TOKEN);
    await render('/', server(() => NEW_TOKEN));
    await waitFor(() => Boolean(loginScreen()), 'the sign-in screen');

    expect(document.body.querySelector('[data-session-expired]')?.textContent).toContain('Your session expired');
    expect(getToken()).toBe('');
  });

  const edit = () => document.body.querySelector<HTMLButtonElement>('button[aria-label="Edit www.example.test. A"]');
  const expired = () => dialog()?.querySelector('[data-session-expired]');

  /** Opens the record, sets its TTL to 900, and saves after the server stopped accepting the token: the save is refused with 401. */
  async function saveWithExpiredSession(accept: (token: string) => void) {
    await waitFor(() => Boolean(edit()), 'the zone page');
    await act(async () => { edit()!.click(); });
    await waitFor(() => Boolean(labelledInput(dialog(), 'TTL (seconds)')), 'the record dialog');
    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, '900'); });
    accept(NEW_TOKEN);
    await act(async () => { buttonIn(dialog(), 'Save record')!.click(); });
    await waitFor(() => Boolean(expired()), 'the session-expired notice in the dialog');
  }

  async function signInAgain() {
    const tokenInput = expired()!.querySelector<HTMLInputElement>('input[type="password"]')!;
    await act(async () => { setInput(tokenInput, NEW_TOKEN); });
    await act(async () => { buttonIn(expired(), 'Sign in again')!.click(); });
    await waitFor(() => !expired() && Boolean(dialog()?.querySelector('[data-session-renewed]')), 'the renewed session');
  }

  it('when a record save is refused with 401, keeps the dialog and the draft, and after signing in again a re-submit sends the same draft once, pinned to the version shown', async () => {
    let accepted = OLD_TOKEN;
    setToken(OLD_TOKEN);
    await render('/zones/example.test.', server(() => accepted));
    // The server stops accepting the token while the operator edits.
    await saveWithExpiredSession(token => { accepted = token; });

    expect(puts()).toHaveLength(1);
    expect(loginScreen()).toBeNull();
    expect(labelledInput(dialog(), 'TTL (seconds)')?.value).toBe('900');
    expect(expired()?.querySelector('[role="alert"]')?.textContent).toContain('Your session expired');
    expect(dialog()?.textContent).not.toContain('missing or invalid bearer token');
    expect(document.activeElement).toBe(expired()!.querySelector<HTMLInputElement>('input[type="password"]'));

    // Signing in again sends nothing but the token check.
    await signInAgain();
    expect(puts()).toHaveLength(1);
    expect(labelledInput(dialog(), 'TTL (seconds)')?.value).toBe('900');
    expect(getToken()).toBe(NEW_TOKEN);

    await act(async () => { buttonIn(dialog(), 'Save record')!.click(); });
    await waitFor(() => !dialog(), 'the dialog to close after the save');

    expect(puts()).toHaveLength(2);
    expect(puts()[1].body).toEqual(puts()[0].body);
    expect(puts()[1].body).toMatchObject({ ttl: 900, rdata: '192.0.2.10' });
    expect(puts().map(call => call.token)).toEqual([`Bearer ${OLD_TOKEN}`, `Bearer ${NEW_TOKEN}`]);
    // Both carry the version the dialog showed; the second is the one the server applied.
    expect(puts().map(call => call.ifMatch)).toEqual([REV1, REV1]);
    expect(puts().map(call => call.status)).toEqual([401, 200]);
    expect(api.record(10)).toMatchObject({ ttl: 900, rdata: '192.0.2.10' });
    expect(loginScreen()).toBeNull();
  });

  /*
   * UI-A-2: a session can stay expired for a long time, and another writer
   * may change the zone meanwhile. The first re-submit after signing in again
   * is pinned to the version the dialog showed, so it is refused with 412 and
   * the conflict view shows the draft against the current version; the
   * concurrent change is never overwritten.
   */
  it('after signing in again, a re-submit over a change another writer made while the session was expired shows the conflict view and never overwrites that change (UI-A-2)', async () => {
    let accepted = OLD_TOKEN;
    setToken(OLD_TOKEN);
    await render('/zones/example.test.', server(() => accepted));
    await saveWithExpiredSession(token => { accepted = token; });
    // While the session is expired, another writer changes the record's RDATA (revision 2).
    api.changeElsewhere({ record: { id: 10, changes: { rdata: '198.51.100.20' } } });
    await signInAgain();
    expect(puts()).toHaveLength(1);

    await act(async () => { buttonIn(dialog(), 'Save record')!.click(); });
    await waitFor(() => Boolean(dialog()?.querySelector('[data-conflict-field]')), 'the conflict view');
    await settle(100);

    // Exactly one PUT after the renewal, pinned to the version the dialog showed, refused.
    expect(puts()).toHaveLength(2);
    expect(puts()[1]).toMatchObject({ token: `Bearer ${NEW_TOKEN}`, ifMatch: REV1, status: 412, body: { ttl: 900, rdata: '192.0.2.10' } });
    expect(api.record(10)).toMatchObject({ ttl: 300, rdata: '198.51.100.20' });
    const rows = [...dialog()!.querySelectorAll('[data-conflict-field]')].map(row => row.getAttribute('data-conflict-field'));
    expect(rows).toEqual(['ttl']);
    expect([...dialog()!.querySelectorAll('[data-conflict-field="ttl"] td')].map(cell => cell.textContent)).toEqual(['300', '900']);
    // The draft cannot be saved again as it was: only applied over the current version, or discarded.
    expect(buttonIn(dialog(), 'Save record')).toBeUndefined();

    await act(async () => { buttonIn(dialog(), 'Apply my changes to the latest version')!.click(); });
    await waitFor(() => !dialog(), 'the dialog to close after the apply');
    expect(puts()).toHaveLength(3);
    expect(puts()[2]).toMatchObject({ ifMatch: REV2, status: 200, body: { ttl: 900, rdata: '198.51.100.20' } });
    // No PUT the server accepted carries the old RDATA over the concurrent change.
    expect(puts().filter(call => call.status === 200 && (call.body as DnsRecord).rdata === '192.0.2.10')).toEqual([]);
    expect(api.record(10)).toMatchObject({ ttl: 900, rdata: '198.51.100.20' });
  });

  it('when the dialog is closed while the session is expired, shows the sign-in screen saying so', async () => {
    let accepted = OLD_TOKEN;
    setToken(OLD_TOKEN);
    await render('/zones/example.test.', server(() => accepted));
    await waitFor(() => Boolean(edit()), 'the zone page');
    await act(async () => { edit()!.click(); });
    await waitFor(() => Boolean(dialog()), 'the record dialog');
    accepted = NEW_TOKEN;
    await act(async () => { buttonIn(dialog(), 'Save record')!.click(); });
    await waitFor(() => Boolean(dialog()?.querySelector('[data-session-expired]')), 'the session-expired notice');

    await act(async () => { buttonIn(dialog(), 'Cancel')!.click(); });
    await waitFor(() => Boolean(loginScreen()), 'the sign-in screen');
    expect(document.body.querySelector('[data-session-expired]')?.textContent).toContain('Your session expired');
    expect(puts()).toHaveLength(1);
  });
});
