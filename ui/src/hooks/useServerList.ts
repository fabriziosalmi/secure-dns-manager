import { useMemo, useRef, useState } from 'react';
import { useInfiniteQuery, useQueryClient, type InfiniteData, type QueryKey } from '@tanstack/react-query';
import { api, type Page } from '../lib/client';
import { ApiError } from '../lib/errors';
import { listQueryString, restartList, type ListFilters } from '../lib/listQuery';

/** A list response that is not `{"items": [...], "next_cursor": ...}`. */
export class ListShapeError extends Error {
  constructor() {
    super('The server answer is not a list page');
    this.name = 'ListShapeError';
  }
}

/** How many pages `reload` reads past the previous depth to find the row a write touched. */
export const KEEP_EXTRA_PAGES = 10;

const isClientError = (error: unknown) => error instanceof ApiError && error.status >= 400 && error.status < 500;

export const isStaleCursor = (error: unknown) => error instanceof ApiError && error.status === 412;

interface ListState { listing: string; restarted: boolean; notice: boolean }

/**
 * One server-side listing: the first page for the given filters, and further
 * pages appended by `loadMore` with the previous page's cursor and the same
 * filters. Rows are shown in the order the server returns them; nothing is
 * sorted or filtered here.
 *
 * A record cursor is bound to the zone revision. When "Load more" answers 412
 * the listing starts again from page 1, once, with a notice; a second 412 in a
 * row is shown as an error with an explicit "start again" instead of looping.
 *
 * After a write, `reload` reads the listing again in place (UX-03); see there.
 */
export function useServerList<T>({ queryKey, path, filters, enabled = true }: { queryKey: QueryKey; path: string; filters: ListFilters; enabled?: boolean }) {
  const client = useQueryClient();
  // Only the filters that are set: a blank filter is no filter.
  const sent = Object.fromEntries(Object.entries(filters).filter(([, value]) => typeof value === 'string' && value !== '')) as ListFilters;
  const key = [...queryKey, sent];
  // Reads follow the client's retry policy (MGMT-024), except client errors:
  // a 400 or a 412 gives the same answer to the same request again.
  const policy = client.getDefaultOptions().queries?.retry ?? 3;
  const retry = (failureCount: number, error: Error) => {
    if (isClientError(error)) return false;
    if (typeof policy === 'function') return policy(failureCount, error);
    return typeof policy === 'boolean' ? policy : failureCount < policy;
  };
  const readPage = async (cursor: string | null) => {
    const page = await api<Page<T>>(`${path}?${listQueryString(sent, cursor)}`);
    if (!page || !Array.isArray(page.items)) throw new ListShapeError();
    return page;
  };
  const query = useInfiniteQuery({
    queryKey: key,
    queryFn: ({ pageParam }) => readPage(pageParam),
    initialPageParam: null as string | null,
    getNextPageParam: last => last.next_cursor ?? undefined,
    enabled,
    // A cached listing of several pages would be refetched page by page with
    // its old cursors; a listing is read again from page 1 instead.
    gcTime: 0,
    refetchOnReconnect: false,
    retry,
  });
  const rows = useMemo(() => query.data?.pages.flatMap(page => page.items) ?? [], [query.data]);

  // The once-guard belongs to one listing (one key): new filters start fresh.
  const listing = JSON.stringify(key);
  const [stored, setStored] = useState<ListState>({ listing, restarted: false, notice: false });
  const state = stored.listing === listing ? stored : { listing, restarted: false, notice: false };

  const restart = async () => {
    setStored({ listing, restarted: false, notice: false });
    await restartList(client, key);
  };
  const loadMore = async () => {
    if (!query.hasNextPage || query.isFetchingNextPage) return;
    const result = await query.fetchNextPage();
    if (result.isFetchNextPageError && isStaleCursor(result.error)) {
      if (state.restarted) {
        // A second 412 in a row: say so and let the operator start again.
        setStored({ listing, restarted: true, notice: false });
        return;
      }
      setStored({ listing, restarted: true, notice: true });
      await restartList(client, key);
      return;
    }
    if (!result.isError) setStored({ listing, restarted: false, notice: false });
  };

  /*
   * UX-03: after a write, the listing is read again in place instead of
   * dropping back to page 1. A write changes the zone revision, and every
   * cursor already loaded is bound to the old one (API-002), so no old cursor
   * is ever sent again: the new listing starts from page 1 with the current
   * filters and sort, and follows only the cursors of the pages it reads
   * itself, until it holds at least as many rows as were shown before the
   * write and the row the write touched (`keep`), or the server has no more.
   * It is assembled off screen and replaces the old rows in one step, so rows
   * of two revisions are never shown together, the row count and the page
   * height stay the same (no scroll jump), and the rows keep their DOM nodes
   * (React keys are record ids), so focus stays where the focus rule put it.
   * To find a row that moved far away in the order, at most KEEP_EXTRA_PAGES
   * pages are read past the previous depth.
   *
   * If the zone changes again while this reads (a 412 on one of its own
   * cursors), it falls back to page 1 once, with the restart notice; any
   * other failure falls back to page 1 too, where the list shows its error.
   * Only the newest reload of a listing applies its result.
   */
  const reloads = useRef(0);
  const [reloading, setReloading] = useState(false);
  const reload = async ({ keep }: { keep?: (item: T) => boolean } = {}) => {
    const generation = ++reloads.current;
    const current = client.getQueryData<InfiniteData<Page<T>, string | null>>(key);
    const shown = current?.pages.reduce((total, page) => total + page.items.length, 0) ?? 0;
    if (shown === 0) { await restartList(client, key); return; }
    await client.cancelQueries({ queryKey: key });
    setReloading(true);
    const pages: Page<T>[] = [];
    const pageParams: (string | null)[] = [];
    let cursor: string | null = null;
    let rowsRead = 0;
    let found = keep === undefined;
    let depth = 0;
    try {
      do {
        const page = await readPage(cursor);
        pages.push(page);
        pageParams.push(cursor);
        rowsRead += page.items.length;
        if (!found && keep) found = page.items.some(keep);
        cursor = page.next_cursor ?? null;
        if (rowsRead >= shown) depth += 1;
      } while (cursor && (rowsRead < shown || (!found && depth <= KEEP_EXTRA_PAGES)));
    } catch (error) {
      if (generation !== reloads.current) return;
      setReloading(false);
      if (isStaleCursor(error)) setStored({ listing, restarted: true, notice: true });
      await restartList(client, key);
      return;
    }
    if (generation !== reloads.current) return;
    client.setQueryData<InfiniteData<Page<T>, string | null>>(key, { pages, pageParams });
    setStored({ listing, restarted: false, notice: false });
    setReloading(false);
  };

  return {
    query,
    rows,
    hasMore: Boolean(query.hasNextPage),
    loadingMore: query.isFetchingNextPage,
    /** The failure of the last "Load more", with the loaded rows still shown. */
    moreError: query.isFetchNextPageError ? query.error : null,
    /** True after an automatic restart caused by a changed zone. */
    restartedNotice: state.notice,
    loadMore,
    restart,
    reload,
    /** True while `reload` reads the listing again; the old rows stay shown until it is done. */
    reloading,
  };
}

/**
 * The text for a list failure: the error as `report` words it (in the UI
 * language, with the request ID), or the page's own fallback for a response
 * that is not a list.
 */
export function listErrorText(error: unknown, fallback: string, report: (error: unknown, fallback?: string) => string): string {
  if (error instanceof ListShapeError || !(error instanceof Error)) return fallback;
  return report(error, fallback);
}
