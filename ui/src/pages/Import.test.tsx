import { act, createElement } from 'react';
import { createRoot, type Root } from 'react-dom/client';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MemoryRouter, Route, Routes } from 'react-router';
import { I18nProvider } from '../i18n/I18nProvider';
import { TableDensityProvider } from '../components/TableDensityProvider';
import { setToken } from '../lib/session';
import { Import } from './Import';

const snapshot = {
  format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-03T12:00:00.000000Z',
  zone: { name: 'example.test.', active: false, soa: { mname: 'ns1.example.test.', rname: 'hostmaster.example.test.', serial: 10, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 } },
  records: [{ name: 'www.example.test.', rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: 'a deliberately long TXT payload that must remain visible in the reviewed diff', active: true }],
};
const preview = {
  mode: 'create', zone: 'example.test.', base_etag: null, source_serial: 10, effective_serial: 10,
  creates: 1, updates: 0, deletes: 0,
  record_changes: [{ action: 'create', before: null, after: snapshot.records[0] }],
  soa_changes: [], conflicts: [], warnings: [], canonicalization_notices: [],
  plan_hash: 'sha256:reviewed-plan', preview_id: 'prev_0123456789abcdef0123456789abcdef',
  preview_expires_at: '2026-12-15T23:59:00.000000Z',
};
const json = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json' } });

async function waitFor(element: HTMLElement, predicate: () => boolean) {
  for (let attempt = 0; attempt < 40; attempt += 1) {
    if (predicate()) return;
    await new Promise(resolve => setTimeout(resolve, 10));
  }
  throw new Error(`Timed out waiting for UI state: ${element.textContent}`);
}

describe('zone import review and apply', () => {
  let root: Root | undefined;
  let container: HTMLDivElement | undefined;
  let queryClient: QueryClient | undefined;

  afterEach(async () => {
    if (root) await act(async () => root?.unmount());
    container?.remove();
    root = undefined;
    container = undefined;
    queryClient?.clear();
    queryClient = undefined;
    localStorage.clear();
    sessionStorage.clear();
    vi.unstubAllGlobals();
  });

  async function renderImport(fetchMock: ReturnType<typeof vi.fn>, locale: 'en' | 'it' = 'en') {
    setToken('test-token');
    localStorage.setItem('rdns_locale', locale);
    queryClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    vi.stubGlobal('fetch', fetchMock);
    container = document.createElement('div');
    document.body.append(container);
    root = createRoot(container);
    await act(async () => root?.render(createElement(QueryClientProvider, { client: queryClient! },
      createElement(I18nProvider, null, createElement(TableDensityProvider, null, createElement(MemoryRouter, { initialEntries: ['/import'] },
        createElement(Routes, null,
          createElement(Route, { path: '/import', element: createElement(Import) }),
          createElement(Route, { path: '/zones/:zone', element: createElement('p', null, 'Zone destination') }),
        ),
      ))),
    )));
    const input = container.querySelector<HTMLInputElement>('input[type="file"]')!;
    const file = new File([JSON.stringify(snapshot)], 'example.json', { type: 'application/json' });
    await act(async () => {
      Object.defineProperty(input, 'files', { configurable: true, value: [file] });
      input.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    await waitFor(container, () => container!.textContent?.includes('example.json') ?? false);
  }

  it('in Italian, shows preview conflicts and warnings by their codes, and the server text only for an unknown code', async () => {
    const conflicted = { ...preview, source_serial: 10, effective_serial: 43,
      conflicts: ['zone already exists; select replace to review synchronization', 'a conflict a newer server added'],
      conflict_codes: ['zone_exists', 'some_future_conflict'],
      warnings: ['source SOA serial 10 is informational; the effective serial will be 43'],
      warning_codes: ['source_serial_informational'] };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (input.toString().includes('/jobs')) return json({ items: [], retention_days: 7 });
      return json(conflicted);
    });
    await renderImport(fetchMock, 'it');
    await act(async () => container?.querySelector<HTMLButtonElement>('button')?.click());
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector('[data-import-conflict]'))); });
    const items = (selector: string) => [...container!.querySelectorAll(selector)].map(item => item.textContent);
    expect(items('[data-import-conflict]')).toEqual([
      'La zona esiste già: scegli la sostituzione e rivedi la sua anteprima.',
      'a conflict a newer server added',
    ]);
    expect(items('[data-import-warning]')).toEqual(['Il seriale SOA del file (10) è solo informativo: il seriale effettivo sarà 43.']);
  });

  it('in Italian, shows a refused import by its code with the request ID, and a file that is not JSON in its own words', async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (input.toString().includes('/jobs')) return json({ items: [], retention_days: 7 });
      return json({ error: 'record 2: invalid RDATA: bad address', code: 'invalid_rdata', field: 'records',
        params: { detail: 'bad address', record: 2, record_field: 'rdata' }, request_id: 'req-import-7' }, 400);
    });
    const toast = (await import('react-hot-toast')).default;
    const error = vi.spyOn(toast, 'error').mockImplementation(() => 'toast-id');
    await renderImport(fetchMock, 'it');
    await act(async () => container?.querySelector<HTMLButtonElement>('button')?.click());
    await act(async () => { await waitFor(container!, () => error.mock.calls.length > 0); });
    expect(error.mock.calls[0][0]).toBe('Record 2 del file: Il valore non è valido per questo tipo di record. Dettaglio del parser DNS: bad address ID richiesta: req-import-7');
    error.mockRestore();

    const input = container!.querySelector<HTMLInputElement>('input[type="file"]')!;
    await act(async () => {
      Object.defineProperty(input, 'files', { configurable: true, value: [new File(['{ not json'], 'broken.json', { type: 'application/json' })] });
      input.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector('#import-file-error'))); });
    expect(container!.querySelector('#import-file-error')?.textContent).toBe('Il file non è un export JSON Secure DNS Manager v1 né un file di zona.');
  });

  it('converts a BIND zone file under the reviewed zone name, then previews the converted document', async () => {
    const calls: Array<{ url: string; body: unknown }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.includes('/jobs')) return json({ items: [], retention_days: 7 });
      calls.push({ url, body: JSON.parse(String(init?.body)) });
      if (url.endsWith('/imports/convert')) {
        return calls.length === 1
          ? json({ error: 'line 3: unknown record type: BOGUS', code: 'invalid_zone_file', field: 'zone_file', params: { line: 3, detail: 'unknown record type: BOGUS' } }, 400)
          : json(snapshot);
      }
      return json(preview);
    });
    const toast = (await import('react-hot-toast')).default;
    const error = vi.spyOn(toast, 'error').mockImplementation(() => 'toast-id');
    await renderImport(fetchMock);
    const text = '$TTL 1h\n@ IN SOA ns1 hostmaster 10 1h 15m 1w 5m\n';
    const input = container!.querySelector<HTMLInputElement>('input[type="file"]')!;
    await act(async () => {
      Object.defineProperty(input, 'files', { configurable: true, value: [new File([text], 'db.example.test')] });
      input.dispatchEvent(new Event('change', { bubbles: true }));
      await new Promise(resolve => setTimeout(resolve, 0));
    });
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector('[aria-describedby="import-zone-name-hint"]'))); });
    const name = container!.querySelector<HTMLInputElement>('[aria-describedby="import-zone-name-hint"]')!;
    expect(name.value).toBe('example.test');

    const review = () => [...container!.querySelectorAll('button')].find(button => button.textContent?.includes('Validate and preview'))!;
    await act(async () => review().click());
    await act(async () => { await waitFor(container!, () => error.mock.calls.length > 0); });
    expect(error.mock.calls[0][0]).toBe('Line 3 of the zone file cannot be imported. DNS parser detail: unknown record type: BOGUS');
    error.mockRestore();
    expect(calls).toHaveLength(1);

    await act(async () => review().click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('reviewed diff') ?? false); });
    expect(calls.slice(1)).toEqual([
      { url: '/api/v1/imports/convert', body: { zone: 'example.test', zone_file: text } },
      { url: '/api/v1/imports/validate?mode=create', body: snapshot },
    ]);
  });

  it('previews the full diff without applying, then applies only with the reviewed plan and create guard', async () => {
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.includes('/jobs')) return json({ items: [], retention_days: 7 });
      calls.push({ url, init });
      if (url.endsWith('/imports/validate?mode=create')) return json(preview);
      if (url.endsWith('/imports?mode=create')) return json({ zone: { name: 'example.test.' }, changed: true, creates: 1, updates: 0, deletes: 0 });
      throw new Error(`Unexpected request: ${url}`);
    });
    await renderImport(fetchMock);

    await act(async () => container?.querySelector<HTMLButtonElement>('button')?.click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('reviewed diff') ?? false); });
    expect(container!.textContent).toContain('deliberately long TXT payload that must remain visible in the reviewed diff');
    expect(calls.map(call => call.url)).toEqual(['/api/v1/imports/validate?mode=create']);

    const applyButton = [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Create example.test.'));
    expect(applyButton).toBeDefined();
    await act(async () => applyButton?.click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('Zone destination') ?? false); });
    expect(calls).toHaveLength(2);
    expect(calls[1].url).toBe('/api/v1/imports?mode=create');
    const headers = new Headers(calls[1].init?.headers);
    expect(headers.get('X-Import-Plan')).toBe('sha256:reviewed-plan');
    expect(headers.get('X-Import-Preview-Id')).toBe('prev_0123456789abcdef0123456789abcdef');
    expect(headers.get('If-None-Match')).toBe('*');
  });

  it('requires explicit delete confirmation and carries the preview ETag on replacement', async () => {
    const replacePreview = { ...preview, mode: 'replace', base_etag: '"zone-7-3"', creates: 0, updates: 1, deletes: 1,
      record_changes: [{ action: 'delete', before: snapshot.records[0], after: null }] };
    const calls: Array<{ url: string; init?: RequestInit }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      if (url.includes('/jobs')) return json({ items: [], retention_days: 7 });
      calls.push({ url, init });
      if (url.endsWith('/imports/validate?mode=replace')) return json(replacePreview);
      if (url.endsWith('/imports?mode=replace')) return json({ zone: { name: 'example.test.' }, changed: true, creates: 0, updates: 1, deletes: 1 });
      throw new Error(`Unexpected request: ${url}`);
    });
    await renderImport(fetchMock);
    const mode = container!.querySelector<HTMLSelectElement>('select')!;
    await act(async () => {
      mode.value = 'replace';
      mode.dispatchEvent(new Event('change', { bubbles: true }));
    });
    const review = [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Validate and preview'));
    await act(async () => review?.click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('I reviewed the deletions') ?? false); });
    let applyButton = [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Replace example.test.'));
    expect(applyButton?.disabled).toBe(true);
    expect(calls.map(call => call.url)).toEqual(['/api/v1/imports/validate?mode=replace']);

    const checkbox = container!.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
    await act(async () => checkbox.click());
    applyButton = [...container!.querySelectorAll<HTMLButtonElement>('button')].find(button => button.textContent?.includes('Replace example.test.'));
    expect(applyButton?.disabled).toBe(false);
    await act(async () => applyButton?.click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('Zone destination') ?? false); });
    const headers = new Headers(calls[1].init?.headers);
    expect(headers.get('X-Import-Plan')).toBe('sha256:reviewed-plan');
    expect(headers.get('X-Import-Preview-Id')).toBe('prev_0123456789abcdef0123456789abcdef');
    expect(headers.get('If-Match')).toBe('"zone-7-3"');
  });

  it('shows canonicalization notices in the preview before applying (IO-006)', async () => {
    const rewritten = {
      ...preview,
      warnings: ['1 input fields were normalized to canonical DNS presentation'],
      warning_codes: ['canonicalization_applied'],
      canonicalization_notices: [
        { scope: 'record', owner: 'www.example.test.', field: 'rdata', before: 'v=spf1', after: '"v=spf1"' },
      ],
    };
    const fetchMock = vi.fn(async (input: RequestInfo | URL) => {
      if (input.toString().includes('/jobs')) return json({ items: [], retention_days: 7 });
      return json(rewritten);
    });
    await renderImport(fetchMock);
    await act(async () => container?.querySelector<HTMLButtonElement>('button')?.click());
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector('[data-canonicalization-notices]'))); });
    expect(container!.querySelector('[data-canonicalization-notices]')?.textContent).toContain('v=spf1 → "v=spf1"');
  });

  it('queues an async import job, displays progress and terminal states, and cancels an active job (MGMT-015, MGMT-027)', async () => {
    const runningJob = {
      id: 'job_0123456789abcdef0123456789abcdef',
      kind: 'zone_import',
      state: 'running',
      actor: 'admin',
      target_zone: 'example.test.',
      progress_percent: 50,
      progress_message: 'applying zone changes',
      result: null,
      error_code: null,
      error_message: null,
      retention_days: 7,
      created_at: '2026-12-16T10:00:00.000000Z',
      started_at: '2026-12-16T10:00:01.000000Z',
      completed_at: null,
      updated_at: '2026-12-16T10:00:02.000000Z',
    };
    const failedJob = {
      ...runningJob,
      id: 'job_fedcba9876543210fedcba9876543210',
      state: 'failed',
      progress_percent: 25,
      progress_message: 'job failed',
      error_code: 'zone_exists',
      error_message: 'zone already exists',
      completed_at: '2026-12-16T10:00:03.000000Z',
    };
    let jobsState = [runningJob, failedJob];
    const mutationCalls: Array<{ method: string; url: string }> = [];
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const url = input.toString();
      const method = init?.method ?? 'GET';
      if (method === 'GET' && url.includes('/jobs')) return json({ items: jobsState, retention_days: 7 });
      if (method === 'POST' && url.endsWith('/imports/validate?mode=create')) return json(preview);
      if (method === 'POST' && url.endsWith('/imports?mode=create&async=true')) {
        mutationCalls.push({ method, url });
        const queued = { ...runningJob, id: 'job_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', state: 'queued', progress_percent: 0, progress_message: 'queued for asynchronous zone import' };
        jobsState = [queued, ...jobsState];
        return json(queued, 202);
      }
      if (method === 'DELETE' && url.endsWith(`/jobs/${runningJob.id}`)) {
        mutationCalls.push({ method, url });
        const cancelling = { ...runningJob, state: 'cancellation_requested', progress_message: 'cancellation requested' };
        jobsState = jobsState.map(item => (item.id === runningJob.id ? cancelling : item));
        return json(cancelling, 200);
      }
      throw new Error(`Unexpected request: ${method} ${url}`);
    });

    await renderImport(fetchMock);
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector(`[data-job-row="${runningJob.id}"]`))); });

    const progress = container!.querySelector<HTMLElement>(`[data-job-row="${runningJob.id}"] [role="progressbar"]`);
    expect(progress?.getAttribute('aria-valuenow')).toBe('50');
    expect(progress?.getAttribute('aria-valuemin')).toBe('0');
    expect(progress?.getAttribute('aria-valuemax')).toBe('100');
    expect(container!.querySelector('[data-job-error="zone_exists"]')?.textContent).toContain('zone already exists');

    // Preview and submit asynchronously via "Run in background".
    await act(async () => container?.querySelector<HTMLButtonElement>('button')?.click());
    await act(async () => { await waitFor(container!, () => container!.textContent?.includes('Run in background') ?? false); });
    const asyncBtn = [...container!.querySelectorAll<HTMLButtonElement>('button')].find(btn => btn.textContent?.includes('Run in background'));
    expect(asyncBtn).toBeDefined();
    await act(async () => asyncBtn?.click());
    await act(async () => { await waitFor(container!, () => Boolean(container!.querySelector('[data-job-row="job_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]'))); });

    // Cancel the running job and verify state transitions to cancellation_requested.
    const cancelBtn = container!.querySelector<HTMLButtonElement>(`[data-job-row="${runningJob.id}"] button`);
    expect(cancelBtn?.textContent).toContain('Cancel');
    await act(async () => cancelBtn?.click());
    await act(async () => { await waitFor(container!, () => container!.querySelector(`[data-job-row="${runningJob.id}"]`)?.getAttribute('data-job-state') === 'cancellation_requested'); });
    expect(mutationCalls).toEqual([
      { method: 'POST', url: '/api/v1/imports?mode=create&async=true' },
      { method: 'DELETE', url: `/api/v1/jobs/${runningJob.id}` },
    ]);
  });
});
