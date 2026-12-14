import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import toast from 'react-hot-toast';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { contractServer, zoneEtag, type ContractReply, type ContractServer } from '../test/contractServer';
import { ZoneDetail } from './ZoneDetail';

/*
 * UI-006 focus rule (UX-02, UX-23), per-type RDATA drafts (UX-07) and SOA
 * field errors (UX-09) on the zone page, against a server that keeps the
 * records and the precondition contract (test/contractServer) and answers the
 * listing after every write.
 *
 * In a browser, a control that turns busy (disabled) right after its click
 * loses focus to <body> (the HTML focus fixup rule); jsdom keeps focus on a
 * disabled element instead. The tests therefore click without focusing first,
 * so every dialog opens with focus on <body>, as in Chrome.
 */

const zone: Zone = {
  id: 1, name: 'example.test.', soa_mname: 'ns1.example.test.', soa_rname: 'hostmaster.example.test.', soa_serial: 2026110301,
  soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: true, revision: 1, etag: zoneEtag(1, 1),
};
const www: DnsRecord = { id: 10, zone_id: 1, name: 'www.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true };
const www2: DnsRecord = { id: 11, zone_id: 1, name: 'www2.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.11', active: true };

const ZONE_PATH = '/api/v1/zones/example.test';
const LIST_PATH = `${ZONE_PATH}/records`;

/** The zone with `records`; `soaPatch` and `recordPut` answer those writes instead, once their If-Match was accepted. */
function server(records: DnsRecord[], overrides: { soaPatch?: ContractReply; recordPut?: ContractReply } = {}) {
  return contractServer({
    zones: [zone], records,
    respond: request => request.method === 'PATCH' && request.path === ZONE_PATH ? overrides.soaPatch
      : request.method === 'PUT' && request.recordId !== null ? overrides.recordPut
        : undefined,
  });
}

async function settle(ms = 10) {
  await act(async () => { await new Promise(resolve => setTimeout(resolve, ms)); });
}

async function waitFor(check: () => boolean, label: string) {
  for (let attempt = 0; attempt < 80; attempt += 1) {
    if (check()) return;
    await settle();
  }
  throw new Error(`Timed out waiting for ${label}`);
}

const dialog = () => document.body.querySelector<HTMLElement>('[role="dialog"]');
const alertDialog = () => document.body.querySelector<HTMLElement>('[role="alertdialog"]');
const buttonIn = (scope: ParentNode | null | undefined, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
const labelledInput = (scope: ParentNode | null, label: string) => [...(scope?.querySelectorAll('label') ?? [])].find(element => element.textContent?.startsWith(label))?.querySelector('input') ?? null;
const heading = () => document.body.querySelector('h1');
const rowHeader = (name: string) => [...document.body.querySelectorAll<HTMLElement>('tbody th[scope="row"]')].find(cell => cell.textContent === name);

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function click(element: HTMLElement | null | undefined) {
  expect(element).toBeTruthy();
  await act(async () => { element!.click(); });
}

describe('the zone page returns focus by one rule and keeps what the operator typed', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;
  let api: ContractServer;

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

  async function render(server: ContractServer, path = '/zones/example.test.') {
    vi.spyOn(toast, 'success').mockImplementation(() => 'toast-id');
    setToken('test-token');
    localStorage.setItem('rdns_locale', 'en');
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    api = server.install();
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, { initialEntries: [path] },
            createElement(Routes, null, createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) })),
          ),
        ),
      ),
    )));
    await waitFor(() => heading()?.textContent === zone.name && Boolean(container?.querySelector('[data-records-table]')), 'the zone page');
  }

  const writes = () => api.writes();
  const editButton = (record: DnsRecord) => container?.querySelector<HTMLButtonElement>(`button[aria-label="Edit ${record.name} ${record.rtype}"]`);
  const deleteButton = (record: DnsRecord) => container?.querySelector<HTMLButtonElement>(`button[aria-label="Delete ${record.name} ${record.rtype}"]`);
  // The last request of the page: the record listing read again after the write.
  const reread = (afterWrites: number) => writes().length === afterWrites && api.calls.at(-1)?.method === 'GET';

  async function openEdit(record: DnsRecord) {
    await click(editButton(record));
    await waitFor(() => Boolean(labelledInput(dialog(), 'TTL (seconds)')), 'the record dialog');
  }

  it('returns focus to the Edit button after a record is saved and the list is read again', async () => {
    await render(server([www, www2]));
    await waitFor(() => Boolean(rowHeader(www.name)), 'the records');
    await openEdit(www);
    await act(async () => { setInput(labelledInput(dialog(), 'TTL (seconds)')!, '600'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => !dialog() && reread(1) && container!.textContent!.includes('600s'), 'the saved record read back');

    expect(document.activeElement).toBe(editButton(www));
  });

  it('returns focus to the Edit button after Cancel', async () => {
    await render(server([www, www2]));
    await waitFor(() => Boolean(rowHeader(www.name)), 'the records');
    await openEdit(www);
    await click(buttonIn(dialog(), 'Cancel'));

    expect(dialog()).toBeNull();
    expect(document.activeElement).toBe(editButton(www));
  });

  it('returns focus to the Delete button when the delete confirmation is cancelled', async () => {
    await render(server([www, www2]));
    await waitFor(() => Boolean(rowHeader(www.name)), 'the records');
    await click(deleteButton(www));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    await click(buttonIn(alertDialog(), 'Cancel'));

    expect(alertDialog()).toBeNull();
    expect(document.activeElement).toBe(deleteButton(www));
  });

  it('after a confirmed delete, focuses the next row, since the deleted row is gone', async () => {
    await render(server([www, www2]));
    await waitFor(() => Boolean(rowHeader(www.name)), 'the records');
    await click(deleteButton(www));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog() && !rowHeader(www.name), 'the deleted row to leave the table');

    expect(document.activeElement).toBe(rowHeader(www2.name));
  });

  it('after deleting the last row, focuses the row before it, and with no row left the page heading', async () => {
    await render(server([www, www2]));
    await waitFor(() => Boolean(rowHeader(www2.name)), 'the records');
    await click(deleteButton(www2));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog() && !rowHeader(www2.name), 'the deleted row to leave the table');
    expect(document.activeElement).toBe(rowHeader(www.name));

    await click(deleteButton(www));
    await waitFor(() => Boolean(alertDialog()), 'the delete confirmation');
    await click(buttonIn(alertDialog(), 'Delete'));
    await waitFor(() => !alertDialog() && !rowHeader(www.name), 'the table to empty');
    expect(document.activeElement).toBe(heading());
    expect(heading()?.textContent).toBe(zone.name);
  });

  it('after Clear filters removes its own button, focuses the search box', async () => {
    await render(server([www, www2]), '/zones/example.test.?type=A');
    const clear = () => buttonIn(container, 'Clear filters');
    await waitFor(() => Boolean(clear()) && Boolean(rowHeader(www.name)), 'the filtered records');
    await click(clear());
    await waitFor(() => !clear(), 'the filters to clear');

    expect(document.activeElement).toBe(container?.querySelector('input[type="search"]'));
  });

  it('after a submit refused locally, focuses the invalid field', async () => {
    await render(server([www]));
    await click(buttonIn(container, 'New record'));
    await act(async () => { setInput(labelledInput(dialog(), 'Address')!, '999.0.2.1'); });
    await click(buttonIn(dialog(), 'Save record'));

    const address = labelledInput(dialog(), 'Address')!;
    expect(address.getAttribute('aria-invalid')).toBe('true');
    expect(document.activeElement).toBe(address);
    expect(writes()).toHaveLength(0);
  });

  it('after a submit refused by the server without a field, focuses the dialog alert', async () => {
    await render(server([www], { recordPut: { status: 409, data: { error: 'record conflicts with an existing CNAME' } } }));
    await openEdit(www);
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the dialog alert');

    expect(document.activeElement).toBe(dialog()?.querySelector('[role="alert"]'));
  });

  it('keeps the RDATA typed for each record type: A -> MX -> A restores the address, and only the selected type is sent', async () => {
    await render(server([www]));
    await openEdit(www);
    const type = () => labelledInput(dialog(), 'Record type')!;

    await act(async () => { setInput(type(), 'MX'); });
    expect(labelledInput(dialog(), 'Address')).toBeNull();
    expect(labelledInput(dialog(), 'Preference')?.value).toBe('');
    await act(async () => {
      setInput(labelledInput(dialog(), 'Preference')!, '10');
      setInput(labelledInput(dialog(), 'Mail exchanger')!, 'mail.example.test.');
    });

    await act(async () => { setInput(type(), 'A'); });
    expect(labelledInput(dialog(), 'Address')?.value).toBe('192.0.2.10');
    await act(async () => { setInput(type(), 'MX'); });
    expect(labelledInput(dialog(), 'Preference')?.value).toBe('10');
    expect(labelledInput(dialog(), 'Mail exchanger')?.value).toBe('mail.example.test.');
    await act(async () => { setInput(type(), 'A'); });
    await act(async () => { setInput(labelledInput(dialog(), 'Address')!, '192.0.2.20'); });
    await click(buttonIn(dialog(), 'Save record'));
    await waitFor(() => writes().length === 1, 'the save');

    expect(writes()[0]).toMatchObject({ method: 'PUT', path: `${LIST_PATH}/10`, ifMatch: zoneEtag(1, 1), status: 200 });
    expect(writes()[0].body).toEqual({ name: www.name, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.20', active: true });
  });

  it('shows a SOA field error under its field, tied with aria-invalid and aria-describedby, and focuses it', async () => {
    const handler = server([www], { soaPatch: { status: 400, data: { error: "invalid DNS label 'hostmaster@example'", field: 'soa_rname' } } });
    await render(handler);
    await click(buttonIn(container, 'Edit SOA'));
    await act(async () => { setInput(labelledInput(dialog(), 'RNAME')!, 'hostmaster@example.test.'); });
    await click(buttonIn(dialog(), 'Save'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the field error');

    const rname = labelledInput(dialog(), 'RNAME')!;
    expect(rname.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(rname.getAttribute('aria-describedby') ?? '')?.textContent).toBe("invalid DNS label 'hostmaster@example'");
    expect(rname.closest('label')?.querySelector('[role="alert"]')?.textContent).toBe("invalid DNS label 'hostmaster@example'");
    expect(dialog()?.querySelectorAll('[role="alert"]')).toHaveLength(1);
    expect(labelledInput(dialog(), 'MNAME')?.getAttribute('aria-invalid')).toBe('false');
    expect(document.activeElement).toBe(rname);
    expect(rname.value).toBe('hostmaster@example.test.');

    // Typing again clears the error from the field.
    await act(async () => { setInput(rname, 'hostmaster.example.test.'); });
    expect(rname.getAttribute('aria-invalid')).toBe('false');
    expect(rname.hasAttribute('aria-describedby')).toBe(false);
  });

  it('keeps a SOA error without a field (an older serial) as the dialog alert, and focuses it', async () => {
    await render(server([www], { soaPatch: { status: 400, data: { error: 'SOA serial must be newer under RFC 1982 serial arithmetic' } } }));
    await click(buttonIn(container, 'Edit SOA'));
    await act(async () => { setInput(labelledInput(dialog(), 'SOA serial')!, '1'); });
    await click(buttonIn(dialog(), 'Save'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the dialog alert');

    const alert = dialog()!.querySelector('[role="alert"]');
    expect(alert?.textContent).toBe('SOA serial must be newer under RFC 1982 serial arithmetic');
    expect(dialog()?.querySelectorAll('[aria-invalid="true"]')).toHaveLength(0);
    expect(document.activeElement).toBe(alert);
  });
});
