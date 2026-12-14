import { ArrowDown, ArrowUp, ArrowUpDown } from 'lucide-react';
import { useI18n } from '../i18n/I18nProvider';
import type { ListSort } from '../lib/listQuery';

type Direction = 'ascending' | 'descending';
const ICONS = { ascending: ArrowUp, descending: ArrowDown, none: ArrowUpDown } as const;
const NEXT_LABEL = { ascending: 'sortDescending', descending: 'sortAscending', none: 'sortAscending' } as const;

/**
 * A column header the server can sort by (UI-007). Only the sorted column
 * carries aria-sort, and its arrow shows the direction; the button's name
 * says what a click does. The rows are never reordered here: a click only
 * changes the `sort` parameter, and the server answers in that order (the
 * import preview orders its document with the server's own rules,
 * lib/listSemantics). The explicit role keeps the header a column header in
 * a table that stacks on narrow screens (index.css, data-stack).
 */
export function SortHeader<K extends string>({ column, label, sort, onSort, className, center = false }: { column: K; label: string; sort: ListSort<K> | null; onSort: (column: K) => void; className: string; center?: boolean }) {
  const { t } = useI18n();
  let direction: Direction | undefined;
  if (sort?.key === column) direction = sort.descending ? 'descending' : 'ascending';
  const state = direction ?? 'none';
  const Icon = ICONS[state];
  const name = t('sortBy', { column: label, direction: t(NEXT_LABEL[state]) });
  return <th scope="col" role="columnheader" aria-sort={direction} className={className}>
    <button type="button" data-sort-key={column} onClick={() => onSort(column)} aria-label={name} title={name} className={`inline-flex flex-wrap items-center gap-1 rounded outline-none hover:text-ink focus-visible:ring-2 focus-visible:ring-accent ${center ? 'justify-center' : ''} ${direction ? 'text-ink' : ''}`}>
      {label}<Icon aria-hidden="true" data-sort-direction={state} className={direction ? 'h-3.5 w-3.5' : 'h-3.5 w-3.5 opacity-40'} />
    </button>
  </th>;
}
