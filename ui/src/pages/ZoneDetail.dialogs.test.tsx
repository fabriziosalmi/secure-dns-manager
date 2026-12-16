import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import toast from 'react-hot-toast';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { api } from '../lib/api';
import { setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { contractServer, zoneEtag, type ContractOptions, type ContractServer } from '../test/contractServer';
import { ZoneDetail } from './ZoneDetail';

/*
 * The zone page's dialogs and confirmations against a server that keeps the
 * precondition contract (test/contractServer): every write is pinned to the
 * version the operator was shown there (MGMT-024), and a 412 or a 428 hands
 * the decision back to the operator; nothing is ever re-sent on its own.
 */

/** The cached first page of the unfiltered record listing, as the table stores it. */
const firstPage = (items: DnsRecord[]) => ({ pages: [{ items, next_cursor: null }], pageParams: [null] });

const REV1 = zoneEtag(1, 1);
const REV2 = zoneEtag(1, 2);
const zone: Zone = {
  id: 1, name: 'example.test.', soa_mname: 'ns1.example.test.', soa_rname: 'hostmaster.example.test.', soa_serial: 2026110301,
  soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: REV1,
};
const record: DnsRecord = { id: 10, zone_id: 1, name: 'www.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true };

const ZONE_PATH = '/api/v1/zones/example.test';
const RECORD_PATH = `${ZONE_PATH}/records/10`;
const LIST_PATH = `${ZONE_PATH}/records`;

async function settle(ms = 10) {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 60; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}`);
}

const dialog = () => document.body.querySelector<HTMLElement>('[role="dialog"]');
const alertDialog = () => document.body.querySelector<HTMLElement>('[role="alertdialog"]');
const buttonIn = (scope: ParentNode | null, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
const labelledInput = (scope: ParentNode | null, label: string) => [...(scope?.querySelectorAll('label') ?? [])].find(element => element.textContent?.startsWith(label))?.querySelector('input') ?? null;
const conflictRows = () => [...(dialog()?.querySelectorAll('[data-conflict-field]') ?? [])].map(row => row.getAttribute('data-conflict-field'));
const conflictCells = (field: string) => [...(dialog()?.querySelectorAll(`[data-conflict-field="${field}"] td`) ?? [])].map(cell => cell.textContent);

const textArea = () => dialog()?.querySelector<HTMLTextAreaElement>('textarea#record-rdata-text') ?? null;

function setTextArea(input: HTMLTextAreaElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLTextAreaElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function click(element: HTMLElement | null | undefined) {
  expect(element).toBeTruthy();
  await act(async () => { element!.click(); });
}

describe('zone detail dialogs keep write failures in the dialog and never resend a write on their own', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;
  let server: ContractServer;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.restoreAllMocks();
    vi.unstubAllGlobals();
  });

  /** Renders the page on the server's current zone and records, as the page last read them (cached, never stale on its own). */
  async function render(options: ContractOptions = {}) {
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    server = contractServer({ zones: [zone], records: [record], ...options }).install();
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: Infinity } } });
    queryClient.setQueryData(['zone', zone.name], server.zone());
    queryClient.setQueryData(['records', zone.name, {}], firstPage(server.records()));
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, { initialEntries: ['/zones/example.test.'] },
            createElement(Routes, null, createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) })),
          ),
        ),
      ),
    )));
  }

  const writes = () => server.writes();
  const calls = () => server.calls;

  async function openRecordDialog(name = 'www.example.test.', type = 'A') {
    await click(container?.querySelector<HTMLButtonElement>(`button[aria-label="Edit ${name} ${type}"]`));
    await waitFor(() => Boolean(labelledInput(dialog(), 'TTL (seconds)')), 'the record dialog');
  }

  async function editRecordTtl(ttl: string) {
    await openRecordDialog();
    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, ttl); });
    await click(buttonIn(dialog(), 'Save record'));
  }

  const conflictShown = () => Boolean(dialog()?.querySelector('[data-conflict-field]')) || writes().length > 1;

  it('shows a non-field 409 inside the record dialog as an alert and keeps the draft', async () => {
    const errorToast = vi.spyOn(toast, 'error');
    await render({ respond: request => request.method === 'PUT' ? { status: 409, data: { error: 'record conflicts with an existing CNAME' } } : undefined });
    await editRecordTtl('600');
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the in-dialog alert');

    expect(dialog()?.querySelector('[role="alert"]')?.textContent).toBe('record conflicts with an existing CNAME');
    expect(labelledInput(dialog(), 'TTL (seconds)')?.value).toBe('600');
    expect(buttonIn(dialog(), 'Save record')).toBeDefined();
    expect(errorToast).not.toHaveBeenCalled();
    expect(writes()).toHaveLength(1);
    expect(writes()[0].ifMatch).toBe(REV1);
  });

  /** The dialog was opened on revision 1; another writer then changes the record's RDATA (revision 2). */
  async function editAfterAnotherWriter() {
    await render();
    await openRecordDialog();
    server.changeElsewhere({ record: { id: 10, changes: { rdata: '198.51.100.7' } } });
    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, '600'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(conflictShown, 'the conflict view');
  }

  it('shows a 412 as a conflict view and sends nothing until apply; apply writes once, pinned to the version shown', async () => {
    await editAfterAnotherWriter();
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PUT', path: RECORD_PATH, ifMatch: REV1, status: 412 });

    const view = dialog()!.querySelector<HTMLElement>('[data-conflict-view]')!;
    expect(view.querySelector('[role="alert"]')?.textContent).toContain('This zone changed while you were editing');
    expect(conflictRows()).toEqual(['ttl']);
    expect(conflictCells('ttl')).toEqual(['300', '600']);
    expect(dialog()?.querySelector('button[type="submit"]')).toBeNull();
    const afterConflict = calls().slice(calls().findIndex(call => call.method === 'PUT') + 1);
    expect(afterConflict.some(call => call.method === 'GET' && call.path === RECORD_PATH)).toBe(true);

    await settle(100);
    expect(writes()).toHaveLength(1);

    await click(buttonIn(dialog(), 'Apply my changes to the latest version'));
    await waitFor(() => writes().length === 2 && !dialog(), 'the applied write');
    await settle(50);

    expect(writes()).toHaveLength(2);
    expect(writes()[1]).toMatchObject({ method: 'PUT', path: RECORD_PATH, ifMatch: REV2, status: 200 });
    // The concurrent RDATA change is kept; only the operator's TTL change is applied.
    expect(writes()[1].body).toEqual({ name: 'www.example.test.', rtype: 'A', rclass: 'IN', ttl: 600, rdata: '198.51.100.7', active: true });
    expect(server.record(10)).toMatchObject({ ttl: 600, rdata: '198.51.100.7' });
  });

  it('discarding a 412 conflict closes the dialog, re-reads the zone, and sends no write', async () => {
    await editAfterAnotherWriter();
    expect(writes()).toHaveLength(1);
    const readsBeforeDiscard = calls().length;

    await click(buttonIn(dialog(), 'Discard my changes'));
    await waitFor(() => !dialog(), 'the dialog to close');
    await settle(100);

    expect(writes()).toHaveLength(1);
    expect(calls().slice(readsBeforeDiscard).some(call => call.method === 'GET' && call.path === ZONE_PATH)).toBe(true);
  });

  it('shows a 412 on the SOA dialog as a conflict view; apply patches only the changed field over the version shown', async () => {
    await render();
    // Another writer changes soa_retry; the page still shows revision 1.
    server.changeElsewhere({ zone: { soa_retry: 1200 } });
    await click(buttonIn(container!, 'Edit SOA'));
    await act(async () => { setInput(labelledInput(dialog(), 'Refresh (s)')!, '7200'); });
    await click(buttonIn(dialog(), 'Save'));
    await waitFor(conflictShown, 'the SOA conflict view');
    // UI-A-19: the first write's If-Match is the version the dialog showed, whatever ran before this test.
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: REV1, status: 412 });

    expect(conflictRows()).toEqual(['soa_refresh']);
    expect(conflictCells('soa_refresh')).toEqual(['3600', '7200']);
    await settle(100);
    expect(writes()).toHaveLength(1);

    await click(buttonIn(dialog(), 'Apply my changes to the latest version'));
    await waitFor(() => writes().length === 2 && !dialog(), 'the applied SOA write');
    expect(writes()[1]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: REV2, status: 200 });
    // Only the field the operator changed: the concurrent soa_retry change is not reverted.
    expect(writes()[1].body).toEqual({ soa_refresh: 7200 });
    expect(server.zone()).toMatchObject({ soa_refresh: 7200, soa_retry: 1200 });
  });

  /*
   * UI-A-1: a read that returns a newer zone ETag (a record detail, a records
   * page, the command palette's zone search) must not re-base an open draft
   * onto that version: the write stays pinned to what the dialog shows.
   */
  it('an SOA edit is pinned to the version its dialog shows, even after a record read returned a newer zone ETag (UI-A-1)', async () => {
    await render();
    // Another writer changes soa_retry (revision 2). The page still shows revision 1, soa_retry 900.
    server.changeElsewhere({ zone: { soa_retry: 1200 } });
    // Opening the record dialog reads the record, whose response carries revision 2.
    await openRecordDialog();
    expect(calls().find(call => call.method === 'GET' && call.path === RECORD_PATH)?.status).toBe(200);
    await click(buttonIn(dialog(), 'Cancel'));
    await waitFor(() => !dialog(), 'the record dialog to close');

    await click(buttonIn(container!, 'Edit SOA'));
    expect(labelledInput(dialog(), 'Retry (s)')?.value).toBe('900');
    await act(async () => { setInput(labelledInput(dialog(), 'Refresh (s)')!, '7200'); });
    await click(buttonIn(dialog(), 'Save'));
    await waitFor(conflictShown, 'the SOA conflict view');
    await settle(50);

    const patches = () => writes().filter(call => call.method === 'PATCH');
    expect(patches()).toHaveLength(1);
    expect(patches()[0]).toMatchObject({ ifMatch: REV1, status: 412 });
    expect(patches()[0].body).toMatchObject({ soa_refresh: 7200, soa_retry: 900 });
    // Nothing was written: the concurrent soa_retry stays.
    expect(server.zone()).toMatchObject({ soa_retry: 1200, soa_refresh: 3600, revision: 2 });
    expect(conflictRows()).toEqual(['soa_refresh']);

    await click(buttonIn(dialog(), 'Apply my changes to the latest version'));
    await waitFor(() => patches().length === 2 && !dialog(), 'the applied SOA write');
    expect(patches()[1]).toMatchObject({ ifMatch: REV2, status: 200, body: { soa_refresh: 7200 } });
    expect(server.zone()).toMatchObject({ soa_retry: 1200, soa_refresh: 7200 });
  });

  it('a record edit is pinned to the version its dialog shows, even after a read of the zone returned a newer ETag (UI-A-1)', async () => {
    await render();
    await openRecordDialog();
    // Another writer changes the record (revision 2); a read of the zone (a palette search, a reconnect) sees revision 2.
    server.changeElsewhere({ record: { id: 10, changes: { rdata: '198.51.100.8' } } });
    await act(async () => { await api('/zones/example.test'); });
    expect(calls().at(-1)).toMatchObject({ method: 'GET', path: ZONE_PATH, status: 200 });

    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, '600'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(conflictShown, 'the conflict view');
    await settle(50);

    const puts = () => writes().filter(call => call.method === 'PUT');
    expect(puts()).toHaveLength(1);
    expect(puts()[0]).toMatchObject({ ifMatch: REV1, status: 412, body: { ttl: 600, rdata: '192.0.2.10' } });
    expect(server.record(10)?.rdata).toBe('198.51.100.8');
    expect(conflictRows()).toEqual(['ttl']);
  });

  it('answers a 428 like a 412: the conflict view with the current version, and no write until the operator applies', async () => {
    // The record detail comes back without an ETag, so the dialog has no version to pin its save to.
    let detailReads = 0;
    await render({ respond: request => request.method === 'GET' && request.recordId === 10 && (detailReads += 1) === 1 ? { data: record, etag: null } : undefined });
    await editRecordTtl('600');
    await waitFor(conflictShown, 'the conflict view');
    await settle(100);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PUT', ifMatch: null, status: 428 });
    const view = dialog()!.querySelector<HTMLElement>('[data-conflict-view]')!;
    expect(view.querySelector('[role="alert"]')?.textContent).toContain('The server could not check your change against the version you saw');
    expect(conflictRows()).toEqual(['ttl']);
    expect(conflictCells('ttl')).toEqual(['300', '600']);
    expect(dialog()?.querySelector('button[type="submit"]')).toBeNull();

    await click(buttonIn(dialog(), 'Apply my changes to the latest version'));
    await waitFor(() => writes().length === 2 && !dialog(), 'the applied write');
    expect(writes()[1]).toMatchObject({ method: 'PUT', ifMatch: REV1, status: 200, body: { ttl: 600, rdata: '192.0.2.10' } });
  });

  it('answers a 428 on the SOA dialog with the conflict view, never with a silent re-send', async () => {
    // The page shows a zone it has no version for.
    await render();
    queryClient!.setQueryData(['zone', zone.name], { ...server.zone(), etag: '' });
    await settle();
    await click(buttonIn(container!, 'Edit SOA'));
    await act(async () => { setInput(labelledInput(dialog(), 'Refresh (s)')!, '7200'); });
    await click(buttonIn(dialog(), 'Save'));
    await waitFor(conflictShown, 'the SOA conflict view');
    await settle(100);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', ifMatch: null, status: 428 });
    expect(dialog()?.querySelector('[data-conflict-view] [role="alert"]')?.textContent).toContain('The server could not check your change');
    expect(conflictRows()).toEqual(['soa_refresh']);
  });

  it('names the exact record in the delete confirmation, read when it opens, with TTL and RDATA, truncating a long RDATA visibly', async () => {
    const longText = 'v=spf1 '.padEnd(300, 'x');
    const txt: DnsRecord = { id: 11, zone_id: 1, name: 'www.example.test.', rtype: 'TXT', rclass: 'IN', ttl: 1800, rdata: longText, active: true };
    await render({ records: [record, txt] });

    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. A"]'));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    const body = alertDialog()?.querySelector('#confirm-body');
    expect(body?.textContent).toContain('192.0.2.10');
    expect(body?.textContent).toContain('300 s');
    expect(body?.textContent).toContain('IN');
    await click(buttonIn(alertDialog(), 'Cancel'));

    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. TXT"]'));
    await waitFor(() => Boolean(alertDialog()), 'the second delete confirmation');
    const rdata = alertDialog()?.querySelector<HTMLElement>('[data-record-rdata]');
    expect(alertDialog()?.querySelector('#confirm-body')?.textContent).toContain('1800 s');
    expect(rdata?.title).toBe(longText);
    expect(rdata?.querySelector('[aria-hidden="true"]')?.textContent).toBe(`${longText.slice(0, 120)}…`);
    expect(rdata?.querySelector('.sr-only')?.textContent).toBe(longText);
    expect(calls().map(call => `${call.method} ${call.path}`)).toEqual([`GET ${RECORD_PATH}`, `GET ${LIST_PATH}/11`]);
  });

  it('a record delete is pinned to the record as its confirmation shows it; after a 412 it names the record as it is now, pinned to that version', async () => {
    await render();
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. A"]'));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    // Another writer changes the record while the confirmation is open, and a read of the zone sees that version.
    server.changeElsewhere({ record: { id: 10, changes: { rdata: '198.51.100.9', ttl: 900 } } });
    await act(async () => { await api('/zones/example.test'); });
    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => Boolean(alertDialog()?.textContent?.includes('198.51.100.9')), 'the re-read record');

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'DELETE', path: RECORD_PATH, ifMatch: REV1, status: 412 });
    expect(alertDialog()?.querySelector('#confirm-body')?.textContent).toContain('900 s');
    expect(alertDialog()?.textContent).toContain('This zone changed after it was loaded');
    expect(server.record(10)).toBeDefined();

    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog(), 'the confirmation to close after the delete');
    expect(writes()).toHaveLength(2);
    expect(writes()[1]).toMatchObject({ method: 'DELETE', path: RECORD_PATH, ifMatch: REV2, status: 204 });
    expect(server.record(10)).toBeUndefined();
  });

  it('after a 412 on delete of a record that no longer exists, closes the confirmation and says so', async () => {
    const errorToast = vi.spyOn(toast, 'error').mockImplementation(() => 'toast-id');
    await render();
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. A"]'));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    server.changeElsewhere({ deleteRecord: 10 });
    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog(), 'the confirmation to close');

    expect(errorToast).toHaveBeenCalledWith('The record no longer exists: another change deleted it.');
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'DELETE', ifMatch: REV1, status: 412 });
  });

  it('asks for confirmation before deactivating an active zone, sends nothing until confirmed, and pins the deactivation to the zone shown', async () => {
    await render();
    await click(buttonIn(container!, 'Deactivate zone'));
    await settle(50);

    expect(writes()).toHaveLength(0);
    expect(alertDialog()?.textContent ?? '').toContain('stops being served');

    await click(buttonIn(alertDialog(), 'Deactivate'));
    await waitFor(() => writes().length === 1, 'the deactivate write');
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, body: { active: false }, ifMatch: REV1, status: 200 });
  });

  it('a deactivation refused with 412 keeps its confirmation, pinned to the zone as read again, and sends nothing more until confirmed', async () => {
    await render();
    await click(buttonIn(container!, 'Deactivate zone'));
    // Another writer changes the zone while the confirmation is open, and a read of the zone sees that version.
    server.changeElsewhere({ zone: { soa_refresh: 1800 } });
    await act(async () => { await api('/zones/example.test'); });
    await click(buttonIn(alertDialog(), 'Deactivate'));
    await waitFor(() => Boolean(alertDialog()?.querySelector('[role="alert"]')), 'the refusal in the confirmation');
    await settle(50);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ ifMatch: REV1, status: 412 });
    expect(alertDialog()?.textContent).toContain('This zone changed after it was loaded');

    await click(buttonIn(alertDialog(), 'Deactivate'));
    await waitFor(() => !alertDialog(), 'the confirmation to close');
    expect(writes()).toHaveLength(2);
    expect(writes()[1]).toMatchObject({ ifMatch: REV2, status: 200, body: { active: false } });
    expect(server.zone()).toMatchObject({ active: false, soa_refresh: 1800 });
  });

  it('opens a value the automatic split reproduces as plain text, and stores typed text as quoted 255-octet strings', async () => {
    const txt: DnsRecord = { id: 11, zone_id: 1, name: 'txt.example.test.', rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: `"${'a'.repeat(255)}" "${'b'.repeat(45)}"`, active: true };
    await render({ records: [txt] });
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Edit txt.example.test. TXT"]'));
    await waitFor(() => Boolean(dialog()?.querySelector('[data-txt-panel]')), 'the TXT panel');

    const octets = () => [...(dialog()?.querySelectorAll('[data-txt-octets] li') ?? [])].map(item => item.textContent);
    expect(dialog()?.querySelector('[data-txt-field]')?.getAttribute('data-txt-field')).toBe('text');
    expect(textArea()?.value).toBe(`${'a'.repeat(255)}${'b'.repeat(45)}`);
    expect(octets()).toEqual(['String 1: 255 octets', 'String 2: 45 octets']);
    expect(dialog()?.querySelector('[data-txt-warning]')?.getAttribute('role')).toBe('status');
    expect(dialog()?.querySelector('[data-txt-warning]')?.textContent).toContain('split into 2 strings');
    // Text mode splits by itself: there is nothing to split by hand.
    expect(buttonIn(dialog(), 'Split into 255-octet strings')).toBeUndefined();

    await act(async () => { setTextArea(textArea()!, 'x'.repeat(300)); });
    expect(octets()).toEqual(['String 1: 255 octets', 'String 2: 45 octets']);
    // The several-strings warning does not block the save.
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => writes().length === 1, 'the TXT write');
    expect(writes()[0]).toMatchObject({ method: 'PUT', ifMatch: REV1, status: 200, body: { rdata: `"${'x'.repeat(255)}" "${'x'.repeat(45)}"` } });
  });

  it('stores an SPF policy typed as plain text as one quoted string, with no quoting by hand', async () => {
    await render();
    await click(buttonIn(container!, 'New record'));
    await act(async () => { setInput(labelledInput(dialog(), 'Fully qualified name')!, 'example.test.'); setInput(labelledInput(dialog(), 'Record type')!, 'TXT'); });
    await act(async () => { setTextArea(textArea()!, 'v=spf1 mx -all'); });
    expect([...(dialog()?.querySelectorAll('[data-txt-octets] li') ?? [])].map(item => item.textContent)).toEqual(['String 1: 14 octets']);
    expect(dialog()?.querySelector('[data-txt-warning]')).toBeNull();
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => writes().length === 1, 'the TXT write');
    // A new record is pinned to the zone the page showed when its dialog opened.
    expect(writes()[0]).toMatchObject({ method: 'POST', ifMatch: REV1, status: 201, body: { rtype: 'TXT', rdata: '"v=spf1 mx -all"' } });
  });

  it('keeps strings with their own boundaries in DNS format and saves them as written', async () => {
    const txt: DnsRecord = { id: 13, zone_id: 1, name: 'pair.example.test.', rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: '"part one" "part two"', active: true };
    await render({ records: [txt] });
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Edit pair.example.test. TXT"]'));
    await waitFor(() => Boolean(dialog()?.querySelector('[data-txt-field]')), 'the TXT field');

    expect(dialog()?.querySelector('[data-txt-field]')?.getAttribute('data-txt-field')).toBe('dns');
    expect(dialog()?.querySelector<HTMLInputElement>('input[name="txt-input-mode"][value="text"]')?.disabled).toBe(true);
    expect(dialog()?.querySelector('[data-txt-text-unavailable]')).not.toBeNull();
    expect(labelledInput(dialog(), 'Quoted strings')?.value).toBe('"part one" "part two"');
    await act(async () => { setInput(labelledInput(dialog(), 'Quoted strings')!, '"part one" "part three"'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => writes().length === 1, 'the TXT write');
    expect(writes()[0]).toMatchObject({ method: 'PUT', ifMatch: REV1, status: 200, body: { rdata: '"part one" "part three"' } });
  });

  it('activates an inactive zone with one click on its checklist, the only activation control on the page, pinned to the zone shown', async () => {
    await render({ zones: [{ ...zone, active: false }] });
    const activationButtons = () => [...container!.querySelectorAll('button')].filter(button => /activat|enable/i.test(button.textContent ?? ''));
    expect(activationButtons().map(button => button.textContent?.trim())).toEqual(['Activate zone']);
    await click(buttonIn(container!.querySelector('[data-onboarding]'), 'Activate zone'));
    await waitFor(() => writes().length === 1, 'the activation write');

    expect(alertDialog()).toBeNull();
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, body: { active: true }, ifMatch: REV1, status: 200 });
  });

  it('activation is pinned to the zone the page shows, even after a read returned a newer ETag; after a 412 the next click is pinned to the zone read again', async () => {
    await render({ zones: [{ ...zone, active: false }] });
    // Another writer changes the zone; a read of it sees revision 2 while the page still shows revision 1.
    server.changeElsewhere({ zone: { soa_refresh: 1800 } });
    await act(async () => { await api('/zones/example.test'); });
    await click(buttonIn(container!.querySelector('[data-onboarding]'), 'Activate zone'));
    await waitFor(() => Boolean(container!.querySelector('[data-onboarding] [role="alert"]')), 'the refusal in the checklist');
    await waitFor(() => container!.querySelector('[data-soa-field="soa_refresh"]')?.textContent === '1800 s', 'the zone read again');

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', ifMatch: REV1, status: 412 });
    expect(server.zone()).toMatchObject({ active: false, soa_refresh: 1800 });
    expect(container!.querySelector('[data-onboarding] [role="alert"]')?.textContent).toContain('This zone changed after it was loaded');

    await click(buttonIn(container!.querySelector('[data-onboarding]'), 'Activate zone'));
    await waitFor(() => writes().length === 2, 'the second activation');
    expect(writes()[1]).toMatchObject({ method: 'PATCH', ifMatch: REV2, status: 200, body: { active: true } });
  });

  it('answers a 428 on record delete confirmation by re-reading the record, keeping the confirmation open, and deleting on confirm (UI-003)', async () => {
    let detailReads = 0;
    await render({ respond: request => request.method === 'GET' && request.recordId === 10 && (detailReads += 1) === 1 ? { data: record, etag: null } : undefined });
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. A"]'));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');

    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => Boolean(alertDialog()?.querySelector('[role="alert"]')), 'the 428 refusal in the confirmation');
    await settle(50);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'DELETE', path: RECORD_PATH, ifMatch: null, status: 428 });
    expect(server.record(10)).toBeDefined();

    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog(), 'the confirmation to close after retry');
    expect(writes()).toHaveLength(2);
    expect(writes()[1]).toMatchObject({ method: 'DELETE', path: RECORD_PATH, ifMatch: REV1, status: 204 });
    expect(server.record(10)).toBeUndefined();
  });

  it('answers a 428 on deactivation confirmation by re-reading the zone, keeping the confirmation open, and deactivating on confirm (UI-003)', async () => {
    await render();
    queryClient!.setQueryData(['zone', zone.name], { ...server.zone(), etag: '' });
    await settle();

    await click(buttonIn(container!, 'Deactivate zone'));
    await waitFor(() => Boolean(alertDialog()), 'the deactivation confirmation');
    await click(buttonIn(alertDialog(), 'Deactivate'));
    await waitFor(() => Boolean(alertDialog()?.querySelector('[role="alert"]')), 'the 428 alert inside confirmation');
    await settle(50);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: null, status: 428 });
    expect(server.zone().active).toBe(true);

    await click(buttonIn(alertDialog(), 'Deactivate'));
    await waitFor(() => !alertDialog(), 'the confirmation to close after retry');
    expect(writes()).toHaveLength(2);
    expect(writes()[1]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: REV1, status: 200, body: { active: false } });
    expect(server.zone().active).toBe(false);
  });

  it('answers a 428 on zone activation by showing an alert, re-reading the zone, and succeeding on retry (UI-003)', async () => {
    await render({ zones: [{ ...zone, active: false }] });
    queryClient!.setQueryData(['zone', zone.name], { ...server.zone(), etag: '' });
    await settle();

    await click(buttonIn(container!.querySelector('[data-onboarding]'), 'Activate zone'));
    await waitFor(() => Boolean(container!.querySelector('[data-onboarding] [role="alert"]')), 'the 428 alert in onboarding checklist');
    await settle(50);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: null, status: 428 });
    expect(server.zone().active).toBe(false);

    await click(buttonIn(container!.querySelector('[data-onboarding]'), 'Activate zone'));
    await waitFor(() => writes().length === 2, 'the second activation write');
    expect(writes()[1]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, ifMatch: REV1, status: 200, body: { active: true } });
    expect(server.zone().active).toBe(true);
  });

  it('keeps a delete confirmation open with an inline alert when the server rejects it with 409 conflict (UI-003)', async () => {
    await render({
      respond: request => request.method === 'DELETE' && request.recordId === 10
        ? { status: 409, data: { error: 'Cannot remove the last active apex NS record.', code: 'last_apex_ns', request_id: 'req-409' } }
        : undefined,
    });
    await click(container?.querySelector<HTMLButtonElement>('button[aria-label="Delete www.example.test. A"]'));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');

    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => Boolean(alertDialog()?.querySelector('[role="alert"]')), 'the 409 alert inside confirmation');
    expect(alertDialog()?.querySelector('[role="alert"]')?.textContent).toContain('last active apex NS');
    expect(alertDialog()?.querySelector('[role="alert"]')?.textContent).toContain('req-409');
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'DELETE', path: RECORD_PATH, status: 409 });
    expect(server.record(10)).toBeDefined();
  });

  it('offers the deleted-record recreate path when another writer deletes the record being edited, preserving the draft (UI-003)', async () => {
    await render();
    await openRecordDialog();
    server.changeElsewhere({ deleteRecord: 10 });

    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, '900'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(conflictShown, 'the deleted-record conflict view');
    await settle(50);

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PUT', ifMatch: REV1, status: 412 });
    expect(dialog()?.textContent).toContain('Another change deleted the record you were editing');
    const recreateBtn = buttonIn(dialog(), 'Recreate the record with my values');
    expect(recreateBtn).toBeDefined();

    await click(recreateBtn);
    await waitFor(() => writes().length === 2 && !dialog(), 'the recreated record write');
    expect(writes()[1]).toMatchObject({
      method: 'POST',
      path: LIST_PATH,
      ifMatch: REV2,
      status: 201,
      body: { name: 'www.example.test.', rtype: 'A', ttl: 900, rdata: '192.0.2.10' },
    });
  });
});
