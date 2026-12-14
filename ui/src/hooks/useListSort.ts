import { useSearchParams } from 'react-router';
import { nextSort, parseSort, sortValue, type ListSort } from '../lib/listQuery';

/**
 * The table's sort, kept in the URL as the API's own `sort` parameter, so a
 * reload or back/forward shows the same order. The default (the first key,
 * ascending) is not written to the URL, as the API does not need it.
 * `value` is what is sent; `sort` is null when the URL holds a value that is
 * not one of `keys`, which the server rejects. Sorting is the server's job:
 * this hook only chooses the parameter.
 */
export function useListSort<K extends string>(keys: readonly K[]) {
  const [params, setParams] = useSearchParams();
  const value = params.get('sort') ?? '';
  const sort: ListSort<K> | null = parseSort(value, keys);
  const toggle = (key: K) => setParams(current => {
    const updated = new URLSearchParams(current);
    const next = sortValue(nextSort(parseSort(current.get('sort') ?? '', keys), key), keys);
    if (next) updated.set('sort', next); else updated.delete('sort');
    return updated;
  });
  return { value, sort, toggle };
}
