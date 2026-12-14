import { useEffect, useState } from 'react';
import { useSearchParams } from 'react-router';
import { trimSearch } from '../lib/listQuery';

/** How long typing pauses before the search reaches the URL and the server. */
export const SEARCH_DEBOUNCE_MS = 300;

/**
 * List filters kept in the URL query string, under the same names as the API
 * parameters, so a reload or back/forward shows the same listing. The search
 * box is local while typing and reaches the URL, trimmed, once typing pauses.
 */
export function useListFilters<K extends string>(keys: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const urlSearch = params.get('q') ?? '';
  const [search, setSearch] = useState(urlSearch);
  // The URL search this hook last saw, and the one it is writing itself.
  // React Router applies a URL change in a later render than the keystrokes
  // around it, so the box reacts only when the URL value actually changes,
  // and only to a value it did not write (back/forward): a key pressed while
  // the debounced search or Clear filters reaches the URL is never overwritten.
  const [seenSearch, setSeenSearch] = useState(urlSearch);
  const [writingSearch, setWritingSearch] = useState<string | null>(null);
  if (urlSearch !== seenSearch) {
    setSeenSearch(urlSearch);
    if (urlSearch === writingSearch) setWritingSearch(null);
    else setSearch(urlSearch);
  }

  useEffect(() => {
    const next = trimSearch(search);
    if (next === urlSearch) return undefined;
    const timer = window.setTimeout(() => {
      setWritingSearch(next);
      setParams(current => {
        const updated = new URLSearchParams(current);
        if (next) updated.set('q', next); else updated.delete('q');
        return updated;
      }, { replace: true });
    }, SEARCH_DEBOUNCE_MS);
    return () => window.clearTimeout(timer);
  }, [search, urlSearch, setParams]);

  const values = Object.fromEntries(keys.map(key => [key, key === 'q' ? trimSearch(params.get(key) ?? '') : params.get(key) ?? ''])) as Record<K, string>;
  const setFilter = (key: K, value: string) => setParams(current => {
    const updated = new URLSearchParams(current);
    if (value) updated.set(key, value); else updated.delete(key);
    return updated;
  });
  const clear = () => {
    setSearch('');
    if (urlSearch !== '') setWritingSearch('');
    setParams(current => {
      const updated = new URLSearchParams(current);
      for (const key of keys) updated.delete(key);
      return updated;
    });
  };
  const active = trimSearch(search) !== '' || keys.some(key => (params.get(key) ?? '') !== '');
  return { values, search, setSearch, setFilter, clear, active };
}
