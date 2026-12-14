import { afterEach, describe, expect, it, vi } from 'vitest';
import { listAll } from './client';
import { setToken } from './session';

const json = (body: unknown, status = 200) =>
  new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } });

describe('collection listing', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('follows next_cursor with bounded pages until the last page', async () => {
    setToken('list-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(json({ items: [1, 2], next_cursor: 'c1' }))
      .mockResolvedValueOnce(json({ items: [3], next_cursor: null }));
    await expect(listAll<number>('/zones/example.test/records')).resolves.toEqual([1, 2, 3]);
    const urls = fetchMock.mock.calls.map(call => new URL(call[0].toString(), 'http://localhost'));
    expect(urls.map(url => url.pathname)).toEqual(['/api/v1/zones/example.test/records', '/api/v1/zones/example.test/records']);
    expect(urls.map(url => url.searchParams.get('limit'))).toEqual(['1000', '1000']);
    expect(urls.map(url => url.searchParams.get('cursor'))).toEqual([null, 'c1']);
  });

  it('starts again when the zone changes between pages and never mixes revisions', async () => {
    setToken('list-token');
    vi.spyOn(globalThis, 'fetch')
      .mockResolvedValueOnce(json({ items: ['old-1'], next_cursor: 'c1' }))
      .mockResolvedValueOnce(json({ error: 'zone changed since the first page; start the listing again' }, 412))
      .mockResolvedValueOnce(json({ items: ['new-1', 'new-2'], next_cursor: null }));
    await expect(listAll<string>('/zones/example.test/records')).resolves.toEqual(['new-1', 'new-2']);
  });

  it('gives up after three restarts and on any other error', async () => {
    setToken('list-token');
    const changing = vi.spyOn(globalThis, 'fetch').mockImplementation(async () => json({ error: 'changed' }, 412));
    await expect(listAll('/zones/example.test/records')).rejects.toMatchObject({ status: 412 });
    expect(changing).toHaveBeenCalledTimes(3);
    changing.mockReset();
    const failing = vi.spyOn(globalThis, 'fetch').mockResolvedValue(json({ error: 'down' }, 503));
    await expect(listAll('/zones')).rejects.toMatchObject({ status: 503 });
    expect(failing).toHaveBeenCalledTimes(1);
  });
});
