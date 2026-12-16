import { ApiError } from './errors';
import { demoGet } from './demoData';
import { isDemoMode } from './session';
import { api as httpApi, apiWithEtag as httpApiWithEtag, parseHealth, readHealth as httpReadHealth, type ApiResult, type HealthReading } from './api';

export { ifMatch, zonePath, recordsPath } from './api';
export type {
  ApiHealth,
  ApiCapabilities,
  AuditEvent,
  CacheFlushResponse,
  DiagnosticsQueryResponse,
  DiagnosticsRecord,
  GlobalStats,
  HealthReading,
  QueryStatsSummary,
  RpzHealthSnapshot,
  RuntimeStats,
  Zone,
  ZoneInventorySummary,
  ZoneStats,
  DnsRecord,
  Page,
} from './api';
import type { Page } from './api';
import { listQueryString, type ListFilters } from './listQuery';

/** Selects a transport for the same management contract; the demo never writes. */
export function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  if (!isDemoMode()) return httpApi<T>(path, init);
  if ((init.method ?? 'GET').toUpperCase() !== 'GET') return Promise.reject(new ApiError('Demo mode is read only', 403, undefined, undefined, { code: 'demo_read_only' }));
  return Promise.resolve().then(() => demoGet<T>(path));
}

/** `api` plus the response ETag; the demo has no versions, so its ETag is null. */
export function apiWithEtag<T>(path: string, init: RequestInit = {}): Promise<ApiResult<T>> {
  if (!isDemoMode()) return httpApiWithEtag<T>(path, init);
  return api<T>(path, init).then(data => ({ data, etag: null }));
}

/** GET /health through the selected transport; the demo answers 200 with its sample body. */
export function readHealth(): Promise<HealthReading> {
  if (!isDemoMode()) return httpReadHealth();
  return Promise.resolve().then(() => ({ health: parseHealth(demoGet<unknown>('/health')), httpStatus: 200 }));
}

const LIST_PAGE_SIZE = 1000;
const LIST_ATTEMPTS = 3;

/**
 * Reads a whole collection page by page. A record listing is bound to one
 * zone revision: if the zone changes between pages the API answers 412 and
 * the listing starts again, so the result never mixes two revisions. Reads
 * are idempotent, so restarting is within the retry policy (MGMT-024).
 * `filters` are sent with every page, as a cursor is valid only for them.
 */
export async function listAll<T>(path: string, filters: ListFilters = {}): Promise<T[]> {
  for (let attempt = 1; ; attempt += 1) {
    try {
      const items: T[] = [];
      let cursor: string | null = null;
      do {
        const query = new URLSearchParams(listQueryString(filters, cursor, LIST_PAGE_SIZE));
        const page: Page<T> = await api<Page<T>>(`${path}?${query.toString()}`);
        items.push(...page.items);
        cursor = page.next_cursor;
      } while (cursor);
      return items;
    } catch (error) {
      if (!(error instanceof ApiError && error.status === 412) || attempt >= LIST_ATTEMPTS) throw error;
    }
  }
}
