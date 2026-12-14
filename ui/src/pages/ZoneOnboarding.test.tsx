import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import toast from 'react-hot-toast';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { I18nProvider } from '../i18n/I18nProvider';
import { setDemoMode, setToken } from '../lib/session';
import type { DnsRecord, Zone } from '../lib/api';
import { contractServer, zoneEtag, type ContractReply, type ContractServer } from '../test/contractServer';
import { ZoneDetail } from './ZoneDetail';
import { Zones } from './Zones';

// The exact 409 body update_zone returns when no active IN NS record sits at the apex (src/api/zones.rs).
const NO_APEX_NS = 'zone cannot be activated: add at least one active IN NS record at the zone apex';
const DRAFT_SERIAL = 1;
// The serial the server commits once the apex NS is written (one record write): never the one the page loaded first.
const SERIAL_AFTER_NS = DRAFT_SERIAL + 1;

const draftZone = (overrides: Partial<Zone> = {}): Zone => ({
  id: 7, name: 'new.test.', soa_mname: 'ns1.new.test.', soa_rname: 'hostmaster.new.test.', soa_serial: DRAFT_SERIAL,
  soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active: false, revision: 1, etag: zoneEtag(7, 1),
  ...overrides,
});
const nsRecord = (overrides: Partial<DnsRecord> = {}): DnsRecord => ({ id: 70, zone_id: 7, name: 'new.test.', rtype: 'NS', rclass: 'IN', ttl: 3600, rdata: 'ns1.example.net.', active: true, ...overrides });

const ZONE_PATH = '/api/v1/zones/new.test';
const RECORDS_PATH = `${ZONE_PATH}/records`;

/**
 * The management API (test/contractServer: zones are created as sent, every
 * write is pinned by If-Match, and a record write advances the SOA serial
 * once), plus the rule this flow depends on: activation is refused without an
 * active IN NS record at the apex.
 */
function draftServer(options: { zone?: Zone | null; records?: DnsRecord[]; createError?: ContractReply; activationError?: ContractReply } = {}) {
  return contractServer({
    zones: options.zone === null ? [] : [options.zone ?? draftZone()],
    records: options.records ?? [],
    respond: (request, server) => {
      if (request.method === 'POST' && request.path === '/api/v1/zones') return options.createError;
      if (request.method === 'PATCH' && request.zone && (request.body as Partial<Zone>).active && !request.zone.active) {
        const apexNs = server.records(request.zone.name).some(record => record.active && record.rtype === 'NS' && record.rclass === 'IN' && record.name === request.zone!.name);
        if (!apexNs) return options.activationError ?? { status: 409, data: { error: NO_APEX_NS } };
      }
      return undefined;
    },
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
const checklist = () => document.body.querySelector<HTMLElement>('[data-onboarding]');
const stepState = (id: string) => checklist()?.querySelector(`[data-step="${id}"]`)?.getAttribute('data-state');
const buttonIn = (scope: ParentNode | null | undefined, text: string) => [...(scope?.querySelectorAll<HTMLButtonElement>('button') ?? [])].find(button => button.textContent?.trim() === text);
const labelledInput = (scope: ParentNode | null, label: string) => [...(scope?.querySelectorAll('label') ?? [])].find(element => element.textContent?.startsWith(label))?.querySelector('input') ?? null;

function setInput(input: HTMLInputElement, value: string) {
  Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!.call(input, value);
  input.dispatchEvent(new Event('input', { bubbles: true }));
}

async function click(element: HTMLElement | null | undefined) {
  expect(element).toBeTruthy();
  await act(async () => { element!.click(); });
}

describe('zone onboarding guides a new draft to an apex NS and activation, reading every result back from the server', () => {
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

  async function render(api: ContractServer, path: string, locale: 'en' | 'it' = 'en') {
    setToken('test-token');
    localStorage.setItem('rdns_locale', locale);
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    server = api.install();
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null,
        createElement(TableDensityProvider, null,
          createElement(MemoryRouter, { initialEntries: [path] },
            createElement(Routes, null,
              createElement(Route, { path: '/', element: createElement(Zones) }),
              createElement(Route, { path: '/zones/:zone', element: createElement(ZoneDetail) }),
            ),
          ),
        ),
      ),
    )));
  }

  const writes = () => server.writes();
  const calls = () => server.calls;
  const shownSerial = () => checklist()?.querySelector('[data-onboarding-serial]')?.textContent;
  const soaSerial = () => container?.querySelector('[data-soa-field="soa_serial"]')?.textContent;

  async function openCreateDialog() {
    await waitFor(() => Boolean(buttonIn(container, 'New zone')), 'the zone list');
    await click(buttonIn(container, 'New zone'));
    await act(async () => {
      setInput(labelledInput(dialog(), 'Zone name')!, 'new.test.');
      setInput(labelledInput(dialog(), 'MNAME')!, 'ns1.new.test.');
      setInput(labelledInput(dialog(), 'RNAME')!, 'hostmaster.new.test.');
    });
  }

  async function addApexNs(target: string) {
    await click(buttonIn(checklist(), 'Add apex NS'));
    await waitFor(() => Boolean(labelledInput(dialog(), 'Target')), 'the NS target field');
    await act(async () => { setInput(labelledInput(dialog(), 'Target')!, target); });
    await click(buttonIn(dialog(), 'Save record'));
  }

  it('creates an inactive draft, opens it, and shows the draft step done with the apex NS still to do', async () => {
    await render(draftServer({ zone: null }), '/');
    await openCreateDialog();
    expect(dialog()?.textContent).toContain('The zone is created as an inactive draft');

    await click(buttonIn(dialog(), 'Create zone'));
    await waitFor(() => Boolean(checklist()), 'the draft checklist on the new zone page');

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'POST', path: '/api/v1/zones', body: { name: 'new.test.', active: false } });
    expect(dialog()).toBeNull();
    expect(container?.querySelector('h1')?.textContent).toBe('new.test.');
    expect(stepState('draft')).toBe('done');
    expect(stepState('apex-ns')).toBe('pending');
    expect(stepState('activate')).toBe('pending');
    expect(checklist()?.querySelector('[data-onboarding-state]')?.textContent).toBe('Inactive: not served');
    expect(shownSerial()).toBe(String(DRAFT_SERIAL));
    // The detail page read the zone back itself, not from the create response.
    expect(calls().some(call => call.method === 'GET' && call.path === ZONE_PATH)).toBe(true);
  });

  it('"Add apex NS" opens the record dialog with the apex as the name and NS as the type', async () => {
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Add apex NS')), 'the Add apex NS step');
    await click(buttonIn(checklist(), 'Add apex NS'));

    expect(dialog()?.querySelector('h2')?.textContent).toBe('New record');
    expect(labelledInput(dialog(), 'Fully qualified name')?.value).toBe('new.test.');
    expect(labelledInput(dialog(), 'Record type')?.value).toBe('NS');
    expect(labelledInput(dialog(), 'Target')?.value).toBe('');
    expect(writes()).toHaveLength(0);
  });

  it('after the apex NS is saved, marks the step done and shows the serial the server committed', async () => {
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => stepState('apex-ns') === 'pending' && shownSerial() === String(DRAFT_SERIAL), 'the draft as loaded');

    await addApexNs('ns1.example.net.');
    await waitFor(() => stepState('apex-ns') === 'done', 'the apex NS step to be done');
    await waitFor(() => shownSerial() === String(SERIAL_AFTER_NS), 'the refetched serial');

    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'POST', path: RECORDS_PATH, ifMatch: zoneEtag(7, 1), status: 201, body: { name: 'new.test.', rtype: 'NS', rclass: 'IN', rdata: 'ns1.example.net.', active: true } });
    expect(dialog()).toBeNull();
    expect(shownSerial()).toBe(String(SERIAL_AFTER_NS));
    expect(soaSerial()).toBe(String(SERIAL_AFTER_NS));
    expect(checklist()?.querySelector('[data-onboarding-state]')?.textContent).toBe('Inactive: not served');
    expect(buttonIn(checklist(), 'Add apex NS')).toBeUndefined();
  });

  it('does not count an inactive apex NS, an active NS below the apex, or an active apex NS outside class IN, as the apex NS step', async () => {
    const records = [nsRecord({ active: false }), nsRecord({ id: 71, name: 'sub.new.test.' }), nsRecord({ id: 72, rclass: 'CH' })];
    await render(draftServer({ records }), '/zones/new.test.');
    await waitFor(() => Boolean(checklist()?.querySelector('[data-step="apex-ns"]')) && container!.textContent!.includes('sub.new.test.'), 'the checklist and records');

    expect(stepState('apex-ns')).toBe('pending');
    expect(buttonIn(checklist(), 'Add apex NS')).toBeDefined();
  });

  /*
   * UI-005 and MGMT-025: a server error reads in the UI language, by its
   * stable code, with the request ID an operator can quote; a field error
   * keeps its place under the field; only an unknown code falls back to the
   * server's English message.
   */
  it('in Italian, shows a refused activation translated by its code, with the request ID', async () => {
    const activationError = { status: 409, data: { error: NO_APEX_NS, code: 'zone_requires_apex_ns', request_id: 'req-activation-1' } };
    await render(draftServer({ activationError }), '/zones/new.test.', 'it');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Attiva la zona')), 'the activation step');

    await click(buttonIn(checklist(), 'Attiva la zona'));
    await waitFor(() => Boolean(checklist()?.querySelector('[role="alert"]')), 'the inline activation alert');

    const alert = checklist()!.querySelector<HTMLElement>('[role="alert"]')!;
    expect(alert.textContent).toContain('Il server non ha attivato la zona');
    expect(alert.querySelector('[data-alert-message]')?.textContent)
      .toBe('La zona non può essere attivata: aggiungi almeno un record NS attivo, classe IN, all’apice della zona. ID richiesta: req-activation-1');
    expect(alert.textContent).not.toContain(NO_APEX_NS);
  });

  it('in Italian, shows a duplicate zone name under the name field, translated and without the request ID', async () => {
    const createError = { status: 409, data: { error: 'zone already exists', code: 'zone_exists', field: 'name', request_id: 'req-create-2' } };
    await render(draftServer({ zone: null, createError }), '/', 'it');
    await waitFor(() => Boolean(buttonIn(container, 'Nuova zona')), 'the zone list');
    await click(buttonIn(container, 'Nuova zona'));
    await act(async () => {
      setInput(labelledInput(dialog(), 'Nome zona')!, 'new.test.');
      setInput(labelledInput(dialog(), 'MNAME')!, 'ns1.new.test.');
      setInput(labelledInput(dialog(), 'RNAME')!, 'hostmaster.new.test.');
    });
    await click(buttonIn(dialog(), 'Crea zona'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the field error');

    const name = labelledInput(dialog(), 'Nome zona')!;
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(name.getAttribute('aria-describedby') ?? '')?.textContent).toBe('Esiste già una zona con questo nome.');
    expect(dialog()?.textContent).not.toContain('zone already exists');
  });

  it('falls back to the server message, with the request ID, only for a code the UI does not know', async () => {
    const activationError = { status: 409, data: { error: 'a refusal a newer server added', code: 'some_future_code', request_id: 'req-future-3' } };
    await render(draftServer({ activationError }), '/zones/new.test.', 'it');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Attiva la zona')), 'the activation step');
    await click(buttonIn(checklist(), 'Attiva la zona'));
    await waitFor(() => Boolean(checklist()?.querySelector('[role="alert"]')), 'the inline activation alert');
    expect(checklist()!.querySelector('[data-alert-message]')?.textContent).toBe('a refusal a newer server added ID richiesta: req-future-3');
  });

  it('shows a refused activation inline with the server message and reports no success', async () => {
    const success = vi.spyOn(toast, 'success').mockImplementation(() => 'toast-id');
    const error = vi.spyOn(toast, 'error').mockImplementation(() => 'toast-id');
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Activate zone')), 'the activation step');

    await click(buttonIn(checklist(), 'Activate zone'));
    await waitFor(() => Boolean(checklist()?.querySelector('[role="alert"]')), 'the inline activation alert');

    const alert = checklist()!.querySelector<HTMLElement>('[role="alert"]')!;
    expect(alert.querySelector('[data-alert-message]')?.textContent).toBe(NO_APEX_NS);
    expect(alert.textContent).toContain('The server did not activate the zone');
    expect(writes()).toHaveLength(1);
    expect(writes()[0]).toMatchObject({ method: 'PATCH', path: ZONE_PATH, body: { active: true }, ifMatch: zoneEtag(7, 1), status: 409 });
    expect(success).not.toHaveBeenCalled();
    expect(error).not.toHaveBeenCalled();
    expect(stepState('activate')).toBe('pending');
    expect(container?.querySelector('[data-zone-state]')?.textContent).toBe('Inactive');
  });

  it('after a refused activation, adding the apex NS clears the reason and activation shows the zone active with the committed serial', async () => {
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Activate zone')), 'the activation step');
    await click(buttonIn(checklist(), 'Activate zone'));
    await waitFor(() => Boolean(checklist()?.querySelector('[role="alert"]')), 'the refused activation');

    await addApexNs('ns1.example.net.');
    await waitFor(() => stepState('apex-ns') === 'done', 'the apex NS step');
    expect(checklist()?.querySelector('[role="alert"]')).toBeNull();

    await click(buttonIn(checklist(), 'Activate zone'));
    await waitFor(() => !checklist(), 'the checklist to close once the zone is active');

    expect(writes().map(call => `${call.method} ${call.path}`)).toEqual([`PATCH ${ZONE_PATH}`, `POST ${RECORDS_PATH}`, `PATCH ${ZONE_PATH}`]);
    // Each write is pinned to the zone the page showed when it was sent: the activation to the one read back after the NS.
    expect(writes().map(call => [call.ifMatch, call.status])).toEqual([[zoneEtag(7, 1), 409], [zoneEtag(7, 1), 201], [zoneEtag(7, 2), 200]]);
    expect(container?.querySelector('[data-zone-state]')?.textContent).toBe('Active');
    expect(soaSerial()).toBe(String(SERIAL_AFTER_NS));
    expect(container?.querySelector('[role="alert"]')).toBeNull();
  });

  it('after a refused activation, a successful record delete clears the reason and shows the serial the server committed', async () => {
    await render(draftServer({ records: [nsRecord({ id: 71, name: 'old.new.test.', rtype: 'A', rdata: '192.0.2.1' })] }), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Activate zone')) && container!.textContent!.includes('old.new.test.'), 'the activation step and records');
    await click(buttonIn(checklist(), 'Activate zone'));
    await waitFor(() => Boolean(checklist()?.querySelector('[role="alert"]')), 'the refused activation');

    await click(container!.querySelector<HTMLButtonElement>('button[aria-label="Delete old.new.test. A"]'));
    await waitFor(() => Boolean(document.body.querySelector('[role="alertdialog"]')), 'the delete confirmation');
    await click(buttonIn(document.body.querySelector('[role="alertdialog"]'), 'Delete'));
    await waitFor(() => !document.body.querySelector('[role="alertdialog"]') && shownSerial() === String(DRAFT_SERIAL + 1), 'the delete to be read back');

    expect(writes().map(call => `${call.method} ${call.path}`)).toEqual([`PATCH ${ZONE_PATH}`, `DELETE ${RECORDS_PATH}/71`]);
    expect(writes()[1]).toMatchObject({ ifMatch: zoneEtag(7, 1), status: 204 });
    expect(checklist()?.querySelector('[role="alert"]')).toBeNull();
    expect(stepState('apex-ns')).toBe('pending');
  });

  it('keeps a create failure the server ties to no form field in the dialog alert, with the typed name, and does not leave the list', async () => {
    // A failure without `field`, such as an internal error, has no form field to sit under.
    await render(draftServer({ zone: null, createError: { status: 500, data: { error: 'internal server error' } } }), '/');
    await openCreateDialog();
    await act(async () => { setInput(labelledInput(dialog(), 'Zone name')!, 'other.test.'); });
    await click(buttonIn(dialog(), 'Create zone'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the in-dialog alert');

    expect(dialog()?.querySelector('[role="alert"]')?.textContent).toBe('internal server error');
    expect(labelledInput(dialog(), 'Zone name')?.getAttribute('aria-invalid')).toBe('false');
    expect(labelledInput(dialog(), 'Zone name')?.value).toBe('other.test.');
    expect(checklist()).toBeNull();
    expect(writes()).toHaveLength(1);
  });

  it('shows a rejected zone name under the name field, with the typed name kept', async () => {
    // create_zone tags every validation error with its request field (tests/api_http.rs, zone_validation_errors_name_the_field_they_reject).
    await render(draftServer({ zone: null, createError: { status: 400, data: { error: "invalid DNS label 'bad name'", field: 'name' } } }), '/');
    await openCreateDialog();
    await act(async () => { setInput(labelledInput(dialog(), 'Zone name')!, 'bad name.'); });
    await click(buttonIn(dialog(), 'Create zone'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the field error');

    const name = labelledInput(dialog(), 'Zone name')!;
    expect(name.value).toBe('bad name.');
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(name.getAttribute('aria-describedby') ?? '')?.textContent).toBe("invalid DNS label 'bad name'");
    expect(dialog()?.querySelectorAll('[role="alert"]')).toHaveLength(1);
    expect(checklist()).toBeNull();
    expect(writes()).toHaveLength(1);
  });

  it('shows a duplicate zone name under the name field', async () => {
    await render(draftServer({ zone: null, createError: { status: 409, data: { error: 'resource already exists', field: 'name' } } }), '/');
    await openCreateDialog();
    await click(buttonIn(dialog(), 'Create zone'));
    await waitFor(() => Boolean(dialog()?.querySelector('[role="alert"]')), 'the field error');

    const name = labelledInput(dialog(), 'Zone name')!;
    expect(name.value).toBe('new.test.');
    expect(name.getAttribute('aria-invalid')).toBe('true');
    expect(document.getElementById(name.getAttribute('aria-describedby') ?? '')?.textContent).toBe('resource already exists');
  });

  it('"Add apex NS" opens with focus on the nameserver target, the only field left to fill', async () => {
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(checklist(), 'Add apex NS')), 'the Add apex NS step');
    await click(buttonIn(checklist(), 'Add apex NS'));

    expect(document.activeElement).toBe(labelledInput(dialog(), 'Target'));
  });

  it('after the apex NS is saved and its step closes, focus moves to the next step, the activation', async () => {
    await render(draftServer(), '/zones/new.test.');
    await waitFor(() => stepState('apex-ns') === 'pending', 'the draft as loaded');
    await addApexNs('ns1.example.net.');
    await waitFor(() => stepState('apex-ns') === 'done' && !buttonIn(checklist(), 'Add apex NS'), 'the apex NS step to be done');

    expect(document.activeElement).toBe(buttonIn(checklist(), 'Activate zone'));
  });

  it('after a successful activation removes the checklist, focus moves to the page heading', async () => {
    await render(draftServer({ records: [nsRecord()] }), '/zones/new.test.');
    await waitFor(() => stepState('apex-ns') === 'done', 'the checklist');
    await click(buttonIn(checklist(), 'Activate zone'));
    await waitFor(() => !checklist(), 'the checklist to close');

    expect(document.activeElement).toBe(container?.querySelector('h1'));
  });

  it('after a zone is created, focus lands on the heading of the new zone page', async () => {
    await render(draftServer({ zone: null }), '/');
    await openCreateDialog();
    await click(buttonIn(dialog(), 'Create zone'));
    await waitFor(() => Boolean(checklist()), 'the new zone page');

    expect(document.activeElement).toBe(container?.querySelector('h1'));
    expect(document.activeElement?.textContent).toBe('new.test.');
  });

  it('a deactivated zone and a never-activated one get the same checklist copy, which never claims the zone is a new draft', async () => {
    // The zone object carries no "was ever active" field, so the page cannot tell them apart: the copy must be true for both.
    await render(draftServer({ zone: draftZone({ active: true }), records: [nsRecord()] }), '/zones/new.test.');
    await waitFor(() => Boolean(buttonIn(container, 'Deactivate zone')), 'the active zone');
    await click(buttonIn(container, 'Deactivate zone'));
    await click(buttonIn(document.body.querySelector('[role="alertdialog"]'), 'Deactivate'));
    await waitFor(() => Boolean(checklist()) && stepState('apex-ns') === 'done', 'the checklist of the deactivated zone');
    const deactivated = checklist()!.closest('section')!.textContent;
    await act(async () => root?.unmount());
    root = undefined;
    container?.remove();

    await render(draftServer({ records: [nsRecord()] }), '/zones/new.test.');
    await waitFor(() => stepState('apex-ns') === 'done', 'the checklist of the never-activated zone');
    const neverActive = checklist()!.closest('section')!.textContent;

    expect(deactivated).toBe(neverActive);
    expect(deactivated).not.toMatch(/draft/i);
    expect(deactivated).toContain('This zone is inactive');
    expect(checklist()?.querySelector('[data-onboarding-state]')?.textContent).toBe('Inactive: not served');
    expect(container?.querySelector('[data-zone-state]')?.textContent).toBe('Inactive');
  });

  it('does not show the draft checklist for an active zone', async () => {
    await render(draftServer({ zone: draftZone({ active: true }), records: [nsRecord()] }), '/zones/new.test.');
    await waitFor(() => Boolean(container?.querySelector('[data-zone-state]')) && container!.textContent!.includes('ns1.example.net.'), 'the active zone');

    expect(checklist()).toBeNull();
    expect(buttonIn(container, 'Add apex NS')).toBeUndefined();
    expect(container?.querySelector('[data-zone-state]')?.textContent).toBe('Active');
  });

  it('in demo mode shows the inactive demo zone checklist without write actions', async () => {
    setDemoMode(true);
    await render(contractServer(), '/zones/internal.example.test.');
    await waitFor(() => stepState('apex-ns') !== undefined && container!.textContent!.includes('git.internal.example.test.'), 'the demo checklist');

    expect(stepState('draft')).toBe('done');
    expect(stepState('apex-ns')).toBe('pending');
    expect(shownSerial()).toBe('2026102503');
    expect(checklist()?.querySelectorAll('button')).toHaveLength(0);
    expect(calls()).toHaveLength(0);
  });
});
