import { QueryClient } from '@tanstack/react-query';

// Reads are idempotent and retry once. Writes never retry on their own:
// every write is conditional (If-Match, If-None-Match: *, or a unique zone
// name), so after an unknown outcome the user reads the zone again instead
// of the client resending the request (MGMT-024).
export function createQueryClient(): QueryClient {
  return new QueryClient({
    defaultOptions: {
      queries: { staleTime: 30_000, gcTime: 120_000, retry: 1, refetchOnWindowFocus: false },
      mutations: { retry: 0 },
    },
  });
}
