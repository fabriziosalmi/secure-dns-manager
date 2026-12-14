import { useQuery } from '@tanstack/react-query';
import { api, readHealth, type ApiCapabilities } from './client';

/**
 * Health is re-read every 30 seconds while the tab is visible. It is one
 * cheap authenticated request; a tighter loop would add load without telling
 * the operator anything new, and the status page has a manual refresh.
 */
export const HEALTH_REFETCH_INTERVAL_MS = 30_000;
/**
 * Capabilities are computed once when the server starts, so they only change
 * across a restart: every 5 minutes is enough to notice one.
 */
export const CAPABILITIES_REFETCH_INTERVAL_MS = 300_000;

export const HEALTH_QUERY_KEY = ['api-health'] as const;
export const CAPABILITIES_QUERY_KEY = ['api-capabilities'] as const;

/** The shell and the status page share this query, so a refresh updates both. */
export function useHealth() {
  return useQuery({
    queryKey: HEALTH_QUERY_KEY,
    queryFn: readHealth,
    staleTime: 15_000,
    refetchInterval: HEALTH_REFETCH_INTERVAL_MS,
    retry: false,
  });
}

export function useCapabilities({ poll = false }: { poll?: boolean } = {}) {
  return useQuery({
    queryKey: CAPABILITIES_QUERY_KEY,
    queryFn: () => api<ApiCapabilities>('/capabilities'),
    staleTime: 60_000,
    refetchInterval: poll ? CAPABILITIES_REFETCH_INTERVAL_MS : false,
    retry: false,
  });
}
