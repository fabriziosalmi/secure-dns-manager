import { MutationObserver, QueryObserver } from '@tanstack/react-query';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { api } from './client';
import { createQueryClient } from './queryClient';
import { setToken } from './session';

describe('management query client retry policy', () => {
  afterEach(() => {
    vi.restoreAllMocks();
    localStorage.clear();
    sessionStorage.clear();
  });

  it('sends a write that fails in transit exactly once', async () => {
    setToken('retry-policy-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('network connection lost'));
    const client = createQueryClient();
    const write = new MutationObserver(client, {
      mutationFn: () => api('/zones/retry.test', { method: 'PATCH', body: '{"soa_refresh":1800}', headers: { 'If-Match': '"zone-1-revision-1"' } }),
    });
    await expect(write.mutate()).rejects.toThrow('network connection lost');
    expect(fetchMock).toHaveBeenCalledTimes(1);
  });

  it('retries a failed read once', async () => {
    setToken('retry-policy-token');
    const fetchMock = vi.spyOn(globalThis, 'fetch').mockRejectedValue(new TypeError('network connection lost'));
    const client = createQueryClient();
    client.setDefaultOptions({ queries: { ...client.getDefaultOptions().queries, retryDelay: 0 } });
    const read = new QueryObserver(client, { queryKey: ['retry-policy'], queryFn: () => api('/zones') });
    await expect(read.refetch({ throwOnError: true })).rejects.toThrow('network connection lost');
    expect(fetchMock).toHaveBeenCalledTimes(2);
  });
});
