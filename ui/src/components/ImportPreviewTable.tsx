import { useCallback, useMemo, useRef, useState } from 'react';
import { Search } from 'lucide-react';
import { Badge } from './ui/Badge';
import { Button } from './ui/Button';
import { ListFooter } from './ListFooter';
import { SortHeader } from './SortHeader';
import { DnsName, inactiveRowClass, StateLabel } from './TableCells';
import { useI18n, type MessageKey } from '../i18n/I18nProvider';
import { ApiError } from '../lib/errors';
import { useErrorText } from '../i18n/apiErrors';
import { filterPreview, previewRows, type ImportRecord, type RecordChange } from '../lib/importPreview';
import { nextSort, RECORD_SORT_KEYS, sortValue, TABLE_PAGE_SIZE, trimSearch, type ListSort, type RecordSortKey } from '../lib/listQuery';
import { returnFocus } from '../lib/focusReturn';
import { useTableDensity } from './TableDensityProvider';

const ORDER: Record<RecordSortKey, readonly [MessageKey, MessageKey]> = {
  name: ['orderRecordsName', 'orderRecordsName'],
  type: ['orderRecordsType', 'orderRecordsType'],
  ttl: ['orderRecordsTtl', 'orderRecordsTtl'],
  active: ['orderRecordsActiveAsc', 'orderRecordsActiveDesc'],
};
const byCodeUnit = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0);

/**
 * The record changes of an import preview (UI-007): search, type and status
 * filters, the record table's sort keys, Clear filters, and bounded pages of
 * 100 rows with Load more, like the zone and record tables. The preview is a
 * document the server already returned, so it is filtered and ordered here,
 * with the server's own list semantics (lib/importPreview). A new filter or
 * sort starts again from the first 100 rows, as a new listing would.
 */
export function ImportPreviewTable({ changes }: { changes: readonly RecordChange[] }) {
  const { t } = useI18n();
  const { errorText } = useErrorText();
  const { density } = useTableDensity();
  const [search, setSearch] = useState('');
  const [type, setType] = useState('');
  const [active, setActive] = useState('');
  const [sort, setSort] = useState<ListSort<RecordSortKey>>({ key: 'name', descending: false });
  const [shown, setShown] = useState(TABLE_PAGE_SIZE);
  const tbody = useRef<HTMLTableSectionElement>(null);
  const focusRow = useCallback((index: number) => { tbody.current?.rows[index]?.querySelector<HTMLElement>('th')?.focus(); }, []);

  const rows = useMemo(() => previewRows(changes), [changes]);
  const types = useMemo(() => [...new Set(rows.map(row => row.rtype))].sort(byCodeUnit), [rows]);
  const result = useMemo(() => {
    try {
      return { rows: filterPreview(rows, { q: search, type, active, sort: sortValue(sort, RECORD_SORT_KEYS) }), error: null };
    } catch (error) {
      if (error instanceof ApiError && error.field === 'q') return { rows: [], error: errorText(error) };
      throw error;
    }
  }, [rows, search, type, active, sort, errorText]);
  const visible = result.rows.slice(0, shown);
  const filtered = trimSearch(search) !== '' || type !== '' || active !== '';
  const restart = () => setShown(TABLE_PAGE_SIZE);
  const state = (record: ImportRecord) => record.active ? t('recordActive') : t('recordOff');
  const describe = (record: ImportRecord | null) => record ? `${record.rdata} · TTL ${record.ttl} · ${state(record)}` : '—';

  return <div data-import-preview className="rounded-panel border border-line">
    <div className="flex flex-wrap items-start gap-2 px-4 py-3">
      <div className="min-w-[12rem] flex-1"><label className="relative block"><span className="sr-only">{t('searchPreview')}</span><Search aria-hidden="true" className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-subtle" /><input type="search" value={search} onChange={event => { setSearch(event.target.value); restart(); }} placeholder={t('searchPreview')} aria-invalid={Boolean(result.error)} aria-describedby={result.error ? 'preview-search-error' : undefined} className="h-8 w-full rounded-control border border-line bg-surface-muted pl-9 pr-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent" /></label>{result.error && <p id="preview-search-error" role="alert" className="mt-1 text-xs text-danger">{result.error}</p>}</div>
      <label className="sr-only" htmlFor="preview-type-filter">{t('type')}</label><select id="preview-type-filter" value={type} onChange={event => { setType(event.target.value); restart(); }} className="h-8 rounded-control border border-line bg-surface-muted px-2.5 text-[13px]"><option value="">{t('allTypes')}</option>{types.map(choice => <option key={choice}>{choice}</option>)}</select>
      <label className="sr-only" htmlFor="preview-status-filter">{t('status')}</label><select id="preview-status-filter" value={active} onChange={event => { setActive(event.target.value); restart(); }} className="h-8 rounded-control border border-line bg-surface-muted px-2.5 text-[13px]"><option value="">{t('allStatuses')}</option><option value="true">{t('recordActive')}</option><option value="false">{t('recordOff')}</option></select>
      {filtered && <Button variant="ghost" size="sm" onClick={event => { const bar = event.currentTarget.parentElement; returnFocus(event.currentTarget, { fallback: () => bar?.querySelector<HTMLElement>('input[type="search"]') ?? null }); setSearch(''); setType(''); setActive(''); restart(); }}>{t('clearFilters')}</Button>}
    </div>
    {result.error ? null : visible.length === 0 ? <p role="status" className="px-4 pb-4 text-sm text-ink-muted">{t('noChangeMatch')}</p> : <>
      <p id="preview-order" data-list-order className="px-4 pb-2 text-xs text-ink-subtle">{t('previewOrder', { direction: t(sort.descending ? 'sortDescending' : 'sortAscending'), order: t(ORDER[sort.key][sort.descending ? 1 : 0]) })} {t('previewColumnsHint')}</p>
      <div className="data-table overflow-x-auto" data-stack="preview" data-density={density}><table role="table" data-preview-table aria-describedby="preview-order" className="w-full table-fixed text-left text-sm md:min-w-[720px]"><thead role="rowgroup"><tr role="row">
        <th scope="col" role="columnheader" className="w-[10%]">{t('change')}</th>
        <SortHeader column="name" label={t('name')} sort={sort} onSort={key => { setSort(current => nextSort(current, key)); restart(); }} className="w-[22%] px-3 py-2" />
        <SortHeader column="type" label={t('type')} sort={sort} onSort={key => { setSort(current => nextSort(current, key)); restart(); }} className="w-[11%] px-3 py-2" />
        <SortHeader column="ttl" label={t('ttl')} sort={sort} onSort={key => { setSort(current => nextSort(current, key)); restart(); }} className="w-[9%] px-3 py-2" />
        <SortHeader column="active" label={t('status')} sort={sort} onSort={key => { setSort(current => nextSort(current, key)); restart(); }} className="w-[12%] px-3 py-2" />
        <th scope="col" role="columnheader" className="w-[18%]">{t('before')}</th>
        <th scope="col" role="columnheader" className="w-[18%]">{t('after')}</th>
      </tr></thead><tbody role="rowgroup" ref={tbody} className="divide-y divide-line-subtle">{visible.map(row => <tr role="row" key={row.id} data-preview-position={row.id} data-inactive={row.active ? undefined : ''} className={row.active ? '' : inactiveRowClass}>
        <td role="cell" data-col="change" className="font-semibold">{t(`importAction${row.change.action}`)}</td>
        <th role="rowheader" scope="row" data-col="name" tabIndex={-1} className="break-words font-mono text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-accent"><DnsName name={row.name} /></th>
        <td role="cell" data-col="type"><Badge tone={row.active ? 'accent' : 'neutral'} className="max-w-full whitespace-normal [overflow-wrap:anywhere]">{row.rtype}</Badge></td>
        <td role="cell" data-col="ttl" className="text-xs tabular-nums"><span aria-hidden="true" className="md:hidden">{t('ttl')} </span>{row.ttl}s</td>
        <td role="cell" data-col="status"><StateLabel active={row.active} label={state(row)} /></td>
        <td role="cell" data-col="before" className="break-all font-mono text-xs text-ink-muted"><span aria-hidden="true" className="font-sans md:hidden">{t('before')}: </span>{describe(row.change.before)}</td>
        <td role="cell" data-col="after" className="break-all font-mono text-xs"><span aria-hidden="true" className="font-sans md:hidden">{t('after')}: </span>{describe(row.change.after)}</td>
      </tr>)}</tbody></table></div>
      <ListFooter loaded={visible.length} hasMore={result.rows.length > shown} loadingMore={false} moreError={null} restartedNotice={false} loadMoreLabel={t('loadMoreChanges')} fallbackError="" onLoadMore={async () => { setShown(count => count + TABLE_PAGE_SIZE); }} onRestart={async () => restart()} focusRow={focusRow} />
    </>}
  </div>;
}
