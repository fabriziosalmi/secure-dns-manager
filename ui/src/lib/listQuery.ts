import type { InfiniteData, QueryClient, QueryKey } from '@tanstack/react-query';
import type { Page } from './api';

/** Items per page the tables ask for: the API default (docs/api.md, Pagination). */
export const TABLE_PAGE_SIZE = 100;

/**
 * Zone list parameters, named as the API query parameters they become. `sort`
 * is not a filter, but a cursor is bound to it the same way.
 */
export interface ZoneListFilters { q?: string; active?: string; sort?: string }
/** Record list parameters, named as the API query parameters they become. */
export interface RecordListFilters { q?: string; type?: string; class?: string; active?: string; sort?: string }
export type ListFilters = ZoneListFilters | RecordListFilters;

/**
 * The keys the API sorts by (docs/api.md, Pagination); the first is the
 * default. A `sort` value is a key, or `-` and a key for descending.
 */
export const ZONE_SORT_KEYS = ['name', 'active'] as const;
export const RECORD_SORT_KEYS = ['name', 'type', 'ttl', 'active'] as const;
export type ZoneSortKey = typeof ZONE_SORT_KEYS[number];
export type RecordSortKey = typeof RECORD_SORT_KEYS[number];
export interface ListSort<K extends string> { key: K; descending: boolean }

/**
 * Reads a `sort` value; blank is the API default (the first key, ascending).
 * Any other value is not one of `keys` and gives null: the UI still sends it,
 * and the server's 400 is what the operator sees.
 */
export function parseSort<K extends string>(value: string, keys: readonly K[]): ListSort<K> | null {
  if (value === '') return { key: keys[0], descending: false };
  const descending = value.startsWith('-');
  const key = (descending ? value.slice(1) : value) as K;
  return keys.includes(key) ? { key, descending } : null;
}

/** The `sort` value for `sort`, or '' for the API default, which is not sent. */
export function sortValue<K extends string>(sort: ListSort<K>, keys: readonly K[]): string {
  if (sort.key === keys[0] && !sort.descending) return '';
  return `${sort.descending ? '-' : ''}${sort.key}`;
}

/** A header click: the sorted column flips direction; another column starts ascending. */
export function nextSort<K extends string>(current: ListSort<K> | null, key: K): ListSort<K> {
  return current?.key === key ? { key, descending: !current.descending } : { key, descending: false };
}

/**
 * Trims a search term the way the server does (Rust `str::trim`, which strips
 * Unicode White_Space at both ends). This is the only client-side change to
 * `q`: whether the rest is acceptable is the server's decision.
 */
export function trimSearch(value: string): string {
  return value.replace(/^\p{White_Space}+|\p{White_Space}+$/gu, '');
}

/**
 * The query string for one page: every non-empty filter, the page size, and
 * the cursor of the previous page when there is one. A cursor is valid only
 * for the same filters, so the same filters are always sent with it.
 */
export function listQueryString(filters: ListFilters, cursor: string | null, limit = TABLE_PAGE_SIZE): string {
  const query = new URLSearchParams();
  for (const [key, value] of Object.entries(filters)) {
    if (typeof value === 'string' && value !== '') query.set(key, value);
  }
  query.set('limit', String(limit));
  if (cursor) query.set('cursor', cursor);
  return query.toString();
}

/**
 * Starts every cached listing under `queryKey` again from its first page.
 * Loaded cursors may no longer be valid (a record cursor is bound to the zone
 * revision, and any write changes it), and refetching several pages of a
 * changed collection could repeat or skip rows. Dropping all but the first
 * page first means the refetch asks only for page 1, while the rows already
 * shown stay visible until it arrives.
 */
export async function restartList(client: QueryClient, queryKey: QueryKey): Promise<void> {
  client.setQueriesData<InfiniteData<Page<unknown>, string | null>>({ queryKey }, data => (
    data && Array.isArray(data.pages) && data.pages.length > 1
      ? { pages: data.pages.slice(0, 1), pageParams: data.pageParams.slice(0, 1) }
      : data
  ));
  await client.invalidateQueries({ queryKey });
}
