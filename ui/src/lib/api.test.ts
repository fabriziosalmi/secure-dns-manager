import { afterEach, describe, expect, it, vi } from 'vitest';
import { verifyToken } from './api';
import { api, apiWithEtag, ifMatch, listAll, readHealth, recordsPath, zonePath, type Page } from './client';
import { ApiError } from './errors';
import { getToken, isDemoMode, setDemoMode, setToken } from './session';

describe('management API client', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('encodes zone names and removes the terminal dot', () => {
    expect(zonePath('example.test.')).toBe('/zones/example.test');
    expect(recordsPath('a b.test.')).toBe('/zones/a%20b.test/records');
  });

  it('verifies and stores an accepted bearer token', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('[]', { status: 200 }));
    await verifyToken('secret-token');
    expect(fetchMock.mock.calls[0][1]?.headers).toEqual({ Authorization: 'Bearer secret-token', Accept: 'application/json' });
    setToken('secret-token');
    expect(getToken()).toBe('secret-token');
  });

  it('sends bearer auth and JSON content type for writes', async () => {
    setToken('secret-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"ok":true}', { status: 200 }));
    await expect(api<{ ok: boolean }>('/zones', { method: 'POST', body: '{}' })).resolves.toEqual({ ok: true });
    const request = fetchMock.mock.calls[0][1] as RequestInit;
    const headers = new Headers(request.headers);
    expect(headers.get('Authorization')).toBe('Bearer secret-token');
    expect(headers.get('Content-Type')).toBe('application/json');
  });

  it('never adds an If-Match the caller did not pass, even after reads of the same zone returned its ETag (UI-A-1)', async () => {
    setToken('etag-test-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(JSON.stringify({ id: 77, name: 'example.test.', revision: 4, etag: '"zone-77-revision-4"' }), {
        status: 200, headers: { ETag: '"zone-77-revision-4"' },
      }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ items: [{ id: 77, name: 'example.test.', revision: 5, etag: '"zone-77-revision-5"' }], next_cursor: null }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ error: 'If-Match with the current zone ETag is required', code: 'precondition_required' }), { status: 428 }))
      .mockResolvedValueOnce(new Response('{"id":1}', { status: 201, headers: { ETag: '"zone-77-revision-6"' } }));
    await expect(apiWithEtag('/zones/example.test')).resolves.toMatchObject({ etag: '"zone-77-revision-4"' });
    await api('/zones?q=example');
    // A write without a version of its own goes out without one: the server answers 428.
    await expect(api('/zones/example.test/records', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 428 });
    expect(new Headers(fetchMock.mock.calls[2][1]?.headers).has('If-Match')).toBe(false);
    // The version a caller pins is sent exactly as given, not the newest one read.
    await api('/zones/example.test/records', { method: 'POST', body: '{}', headers: ifMatch('"zone-77-revision-4"') });
    expect(new Headers(fetchMock.mock.calls[3][1]?.headers).get('If-Match')).toBe('"zone-77-revision-4"');
    expect(ifMatch(null)).toBeUndefined();
    expect(ifMatch('')).toBeUndefined();
  });

  it('clears invalid credentials and emits the auth-invalid event', async () => {
    setToken('expired-token');
    const event = vi.fn();
    window.addEventListener('rdns-auth-invalid', event);
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response('{"error":"unauthorized"}', { status: 401 }));
    await expect(api('/zones')).rejects.toMatchObject({ status: 401, message: 'unauthorized' });
    expect(getToken()).toBe('');
    expect(event).toHaveBeenCalledOnce();
    window.removeEventListener('rdns-auth-invalid', event);
  });

  it('keeps the stable code, params and request ID of an API error (MGMT-025)', async () => {
    setToken('code-token');
    const body = { error: 'limit must be between 1 and 1000', code: 'value_out_of_range', field: 'limit', params: { min: 1, max: 1000 }, request_id: 'body-id' };
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(JSON.stringify(body), { status: 400, headers: { 'X-Request-Id': 'body-id' } }))
      .mockResolvedValueOnce(new Response('Bad Gateway', { status: 502, headers: { 'X-Request-Id': 'proxy-id' } }))
      .mockRejectedValueOnce(new TypeError('Failed to fetch'));
    await expect(api('/zones?limit=0')).rejects.toMatchObject({
      status: 400, field: 'limit', code: 'value_out_of_range', params: { min: 1, max: 1000 }, requestId: 'body-id', message: 'limit must be between 1 and 1000',
    });
    // A body that is not an API error keeps the X-Request-Id header's ID.
    await expect(api('/zones')).rejects.toMatchObject({ status: 502, code: undefined, requestId: 'proxy-id' });
    // No response at all: a client code the UI words itself, not the browser's message.
    await expect(api('/zones')).rejects.toMatchObject({ name: 'ApiError', status: 0, code: 'network_unavailable' });
  });

  it('preserves structured field metadata from validation responses', async () => {
    setToken('validation-token');
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(JSON.stringify({ error: 'invalid RDATA', field: 'rdata' }), { status: 400 }));
    await expect(api('/zones/example.test/records', { method: 'POST', body: '{}' }))
      .rejects.toMatchObject({ name: 'ApiError', status: 400, field: 'rdata', message: 'invalid RDATA' } satisfies Partial<ApiError>);
  });

  it('keeps health warnings end to end and reads a 503 health body as a degraded reading', async () => {
    setToken('health-token');
    const warnings = ['Recursive DNS is open to all IPv4 sources', 'second warning'];
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(new Response(JSON.stringify({ status: 'ok', process: 'ok', database: 'ok', warnings }), { status: 200 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ status: 'unavailable', process: 'ok', database: 'unavailable', warnings }), { status: 503 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ error: 'internal error' }), { status: 500 }))
      .mockResolvedValueOnce(new Response(JSON.stringify({ status: 'ok', process: 'ok', database: 'ok', warnings: [7] }), { status: 200 }));
    await expect(readHealth()).resolves.toEqual({ httpStatus: 200, health: { status: 'ok', process: 'ok', database: 'ok', warnings } });
    await expect(readHealth()).resolves.toEqual({ httpStatus: 503, health: { status: 'unavailable', process: 'ok', database: 'unavailable', warnings } });
    await expect(readHealth()).rejects.toMatchObject({ name: 'ApiError', status: 500 });
    await expect(readHealth()).rejects.toThrow('malformed warnings');
  });

  it('handles empty successful delete responses', async () => {
    vi.spyOn(globalThis, 'fetch').mockResolvedValue(new Response(null, { status: 204 }));
    await expect(api('/zones/example.test?confirm=example.test', { method: 'DELETE' })).resolves.toBeUndefined();
  });

  it('serves sample DNS data in local demo mode without calling the API', async () => {
    const fetchMock = vi.spyOn(globalThis, 'fetch');
    setDemoMode(true);
    expect(isDemoMode()).toBe(true);
    await expect(api<{ status: string }>('/health')).resolves.toEqual({
      status: 'ok', process: 'ok', database: 'ok', warnings: ['Recursive DNS is open to all IPv4 sources'],
    });
    const zones = await api<Page<{ name: string }>>('/zones?limit=1000');
    expect(zones.next_cursor).toBeNull();
    expect(zones.items.map(zone => zone.name)).toContain('example.com.');
    const records = await listAll<{ rtype: string }>('/zones/example.com/records');
    expect(records.map(record => record.rtype)).toContain('MX');
    await expect(api('/zones', { method: 'POST', body: '{}' })).rejects.toMatchObject({ status: 403 });
    expect(fetchMock).not.toHaveBeenCalled();
  });
});
