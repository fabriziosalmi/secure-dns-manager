import { useCallback, useRef, useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import { Link, useNavigate } from 'react-router';
import { useMutation, useQueryClient } from '@tanstack/react-query';
import { ExternalLink, Plus, Search, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { DialogAlert } from '../components/ui/DialogAlert';
import { QueryErrorNotice } from '../components/ui/QueryErrorNotice';
import { api, ifMatch, type Zone, zonePath } from '../lib/client';
import { restartList, ZONE_SORT_KEYS, type ListSort, type ZoneSortKey } from '../lib/listQuery';
import { useListFilters } from '../hooks/useListFilters';
import { useListSort } from '../hooks/useListSort';
import { SortHeader } from '../components/SortHeader';
import { DnsName, inactiveRowClass, StateLabel } from '../components/TableCells';
import type { MessageKey } from '../i18n/I18nProvider';
import { listErrorText, useServerList } from '../hooks/useServerList';
import { ListFooter } from '../components/ListFooter';
import { TableSkeleton } from '../components/TableSkeleton';
import { CopyButton } from '../components/CopyButton';
import { ApiError, isSessionExpiredError } from '../lib/api';
import { fieldErrors } from '../lib/fieldErrors';
import { returnFocus } from '../lib/focusReturn';
import { SessionExpiredNotice } from '../components/SessionExpiredNotice';
import { useAccess } from '../lib/access';
import { isDemoMode } from '../lib/session';
import { useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { useTableDensity } from '../components/TableDensityProvider';
import { useModal } from '../hooks/useModal';

interface ZoneDraft {
  name: string; soa_mname: string; soa_rname: string; soa_refresh: number;
  soa_retry: number; soa_expire: number; soa_minimum: number; soa_ttl: number;
}

const emptyDraft: ZoneDraft = { name: '', soa_mname: '', soa_rname: '', soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600 };
const ZONE_DRAFT_FIELDS = new Set<string>(Object.keys(emptyDraft));
const ZONE_FILTERS = ['q', 'active'] as const;
const ZONES_KEY = ['zones'] as const;
/** The order the server lists zones in for `sort` (docs/api.md, Pagination), as the table caption says it. */
const ZONE_ORDER: Record<ZoneSortKey, readonly [MessageKey, MessageKey]> = {
  name: ['orderZonesName', 'orderZonesName'],
  active: ['orderZonesActiveAsc', 'orderZonesActiveDesc'],
};
const zoneOrderText = (t: (key: MessageKey, values?: Record<string, string>) => string, sort: ListSort<ZoneSortKey>) =>
  t('zonesOrder', { direction: t(sort.descending ? 'sortDescending' : 'sortAscending'), order: t(ZONE_ORDER[sort.key][sort.descending ? 1 : 0]) });

export function Zones() {
  const client = useQueryClient();
  const { t } = useI18n();
  const { errorText, errorReport } = useErrorText();
  const { density } = useTableDensity();
  const demo = isDemoMode();
  const access = useAccess();
  const canCreate = !demo && access.canWriteServer;
  const navigate = useNavigate();
  const [adding, setAdding] = useState(false);
  const [createError, setCreateError] = useState<Error | null>(null);
  const [deletingZone, setDeletingZone] = useState<Zone | null>(null);
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const filters = useListFilters(ZONE_FILTERS);
  const sorting = useListSort(ZONE_SORT_KEYS);
  // The sort is a list parameter like the filters: a new one starts the listing again from page 1, and every cursor is sent with it.
  const list = useServerList<Zone>({ queryKey: ZONES_KEY, path: '/zones', filters: { ...filters.values, sort: sorting.value } });
  const zones = list.query;
  const rows = list.rows;
  const tbody = useRef<HTMLTableSectionElement>(null);
  const focusRow = useCallback((index: number) => { tbody.current?.rows[index]?.querySelector<HTMLElement>('th')?.focus(); }, []);
  const searchError = zones.error instanceof ApiError && zones.error.status === 400 && zones.error.field === 'q' ? errorText(zones.error) : null;
  const listError = zones.isError && zones.data === undefined && !searchError;
  const create = useMutation({
    mutationFn: (draft: ZoneDraft) => api<Zone>('/zones', { method: 'POST', body: JSON.stringify({ ...draft, active: false, soa_serial: 1 }) }),
    // The new draft is onboarded on its own page, which reads the zone back from the server.
    onSuccess: async created => { await restartList(client, ZONES_KEY); setAdding(false); setCreateError(null); toast.success(t('zoneCreated')); navigate(`/zones/${encodeURIComponent(created.name)}`); },
    // A rejected token is explained in the dialog itself, with the draft kept (SessionExpiredNotice).
    onError: error => { if (!isSessionExpiredError(error)) setCreateError(error); },
  });
  // A zone delete is pinned to the ETag of the zone as the listing showed it
  // when the confirmation opened (MGMT-024), never to a newer version read
  // elsewhere. Never retried automatically.
  const remove = useMutation({
    mutationFn: (zone: Zone) => api<void>(`${zonePath(zone.name)}?confirm=${encodeURIComponent(zone.name)}`, { method: 'DELETE', headers: ifMatch(zone.etag) }),
    onSuccess: async () => { await restartList(client, ZONES_KEY); setDeletingZone(null); setDeleteNotice(null); toast.success(t('zoneDeleted')); },
    onError: async (error, zone) => {
      if (isSessionExpiredError(error)) return;
      const stale = error instanceof ApiError && error.status === 412;
      const missing = error instanceof ApiError && error.status === 428;
      if (!stale && !missing) { setDeleteNotice(errorReport(error)); return; }
      // The zone changed: the listing is read again, and the confirmation stays
      // open, pinned to the zone as read now, for the operator to confirm again.
      await restartList(client, ZONES_KEY);
      let latest: Zone | null = null;
      try {
        latest = await api<Zone>(zonePath(zone.name));
      } catch (readError) {
        if (!(readError instanceof ApiError && readError.status === 404)) { setDeleteNotice(errorReport(readError, t('notFound'))); return; }
      }
      if (!latest) { setDeletingZone(null); setDeleteNotice(null); toast.error(t('zoneNoLongerExists')); return; }
      setDeletingZone(latest);
      setDeleteNotice(missing ? t('preconditionRequired') : t('zoneChangedRetry'));
    },
  });

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={t('navGroupDns')} title={t('zonesTitle')} description={t('zonesDescription')} actions={canCreate && <Button variant="primary" icon={<Plus />} onClick={() => setAdding(true)}>{t('newZone')}</Button>} />
      <Section title={t('configuredZones')} description={t('configuredDescription')} flush>
        <div className="flex flex-wrap items-start gap-2 px-5 pb-3">
          <div className="w-full max-w-sm"><label className="relative block"><span className="sr-only">{t('searchZone')}</span><Search className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-subtle" aria-hidden="true" /><input type="search" value={filters.search} onChange={event => filters.setSearch(event.target.value)} placeholder={t('searchZone')} aria-invalid={Boolean(searchError)} aria-describedby={searchError ? 'zone-search-error' : undefined} className="h-8 w-full rounded-control border border-line bg-surface-muted pl-9 pr-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent" /></label>{searchError && <p id="zone-search-error" role="alert" className="mt-1 text-xs text-danger">{searchError}</p>}</div>
          <label className="sr-only" htmlFor="zone-status-filter">{t('status')}</label><select id="zone-status-filter" value={filters.values.active} onChange={event => filters.setFilter('active', event.target.value)} className="h-8 rounded-control border border-line bg-surface-muted px-2.5 text-[13px]"><option value="">{t('allZoneStatuses')}</option><option value="true">{t('active')}</option><option value="false">{t('inactive')}</option></select>
          {filters.active && <Button variant="ghost" size="sm" onClick={event => { const bar = event.currentTarget.parentElement; returnFocus(event.currentTarget, { fallback: () => bar?.querySelector<HTMLElement>('input[type="search"]') ?? null }); filters.clear(); }}>{t('clearFilters')}</Button>}
        </div>
        {zones.isPending && zones.data === undefined && !searchError ? <TableSkeleton label={t('loadingZones')} columns={[{ label: t('zoneName'), className: 'w-[30%]' }, { label: t('soaSerial'), className: 'w-[19%]' }, { label: t('primaryNs'), className: 'w-[27%]' }, { label: t('status'), className: 'w-[12%]' }, { label: t('actions'), className: 'w-[12%]' }]} />
          : searchError ? null
          : listError ? <div className="px-5 pb-5"><QueryErrorNotice message={listErrorText(zones.error, t('zonesUnavailable'), errorReport)} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={zones.isFetching} onRetry={() => { void zones.refetch(); }} /></div>
            : <>
              {zones.isRefetchError && <div className="px-5 pb-3"><QueryErrorNotice compact message={listErrorText(zones.error, t('zonesUnavailable'), errorReport)} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={zones.isFetching} onRetry={() => { void list.restart(); }} /></div>}
              {rows.length === 0 ? <div className="mx-5 mb-5 rounded-control border border-dashed border-line p-8 text-center"><p className="text-sm font-medium" role="status">{filters.active ? t('noMatch') : t('noZones')}</p>{!filters.active && canCreate && <Button className="mt-4" variant="secondary" icon={<Plus />} onClick={() => setAdding(true)}>{t('createFirstZone')}</Button>}</div> : (
          <>{sorting.sort && <p id="zones-order" data-list-order className="px-5 pb-2 text-xs text-ink-subtle">{zoneOrderText(t, sorting.sort)}</p>}<div className="data-table overflow-x-auto" data-stack="zones" data-density={density} aria-busy={zones.isFetching}><table role="table" data-zones-table aria-describedby={sorting.sort ? 'zones-order' : undefined} className="w-full table-fixed text-left text-sm"><thead role="rowgroup"><tr role="row">
            <SortHeader column="name" label={t('zoneName')} sort={sorting.sort} onSort={sorting.toggle} className="w-[30%]" />
            <th scope="col" role="columnheader" className="w-[19%]">{t('soaSerial')}</th>
            <th scope="col" role="columnheader" className="w-[27%]">{t('primaryNs')}</th>
            <SortHeader column="active" label={t('status')} sort={sorting.sort} onSort={sorting.toggle} className="w-[12%] text-center" center />
            <th scope="col" role="columnheader" className="w-[12%] text-center"><span className="sr-only">{t('actions')}</span></th>
          </tr></thead><tbody role="rowgroup" ref={tbody} className="divide-y divide-line-subtle">{rows.map(zone => <tr role="row" key={zone.id} data-zone-name={zone.name} data-inactive={zone.active ? undefined : ''} className={zone.active ? 'hover:bg-surface-muted/60' : inactiveRowClass}>
            <th role="rowheader" scope="row" data-col="name" aria-labelledby={`zone-name-${zone.id}`} tabIndex={-1} className="break-words font-medium outline-none focus-visible:ring-2 focus-visible:ring-accent">{/* The header is named by the zone alone, not also by its copy button. 4 px of inline padding make the link a 24 px pointer target (WCAG 2.5.8) next to that button, without changing the row. */}<Link id={`zone-name-${zone.id}`} className="py-1 font-mono text-accent hover:underline" to={`/zones/${encodeURIComponent(zone.name)}`}><DnsName name={zone.name} /></Link><CopyButton className="-my-1 ml-1" value={zone.name} what={t('copyWhatZoneName', { name: zone.name })} /></th>
            <td role="cell" data-col="serial" className="break-all font-mono text-xs tabular-nums"><span aria-hidden="true" className="font-sans md:hidden">{t('soaSerial')}: </span>{zone.soa_serial}</td>
            <td role="cell" data-col="ns" className="break-words font-mono text-xs"><span aria-hidden="true" className="font-sans md:hidden">{t('primaryNs')}: </span><DnsName name={zone.soa_mname} /></td>
            <td role="cell" data-col="status" className="text-center"><StateLabel active={zone.active} label={zone.active ? t('active') : t('inactive')} /></td>
            <td role="cell" data-col="actions" className="text-center"><div className="flex items-center justify-center gap-1"><Link aria-label={`${t('open')} ${zone.name}`} title={`${t('open')} ${zone.name}`} className="inline-flex h-8 w-8 items-center justify-center rounded-control border border-line bg-surface text-accent hover:bg-accent-subtle md:h-7 md:w-7" to={`/zones/${encodeURIComponent(zone.name)}`}><ExternalLink aria-hidden="true" className="h-4 w-4" /></Link>{!demo && access.canWriteZone(zone.name) && <Button aria-label={`${t('delete')} ${zone.name}`} title={`${t('delete')} ${zone.name}`} size="sm" className="w-8 px-0 md:h-7 md:w-7" variant="danger-outline" icon={<Trash2 />} onClick={() => { setDeleteNotice(null); setDeletingZone(zone); }} />}</div></td>
          </tr>)}</tbody></table></div>
          <ListFooter loaded={rows.length} hasMore={list.hasMore} loadingMore={list.loadingMore} moreError={list.moreError} restartedNotice={list.restartedNotice} loadMoreLabel={t('loadMoreZones')} fallbackError={t('zonesUnavailable')} onLoadMore={list.loadMore} onRestart={list.restart} focusRow={focusRow} /></>
              )}
            </>}
      </Section>
      {adding && <ZoneDialog busy={create.isPending} error={createError} onClearError={() => setCreateError(null)} onClose={() => { setAdding(false); setCreateError(null); }} onSave={draft => { setCreateError(null); create.mutate(draft); }} />}
      {deletingZone && <ConfirmDialog title={t('confirmDeleteZone')} body={t('deleteZoneConfirm', { name: deletingZone.name })} confirmLabel={t('delete')} pendingLabel={t('deleting')} cancelLabel={t('cancel')} destructive busy={remove.isPending} error={deleteNotice} onCancel={() => { setDeletingZone(null); setDeleteNotice(null); }} onConfirm={() => { setDeleteNotice(null); remove.mutate(deletingZone); }} />}
    </div>
  );
}

function ZoneDialog({ busy, error, onClearError, onClose, onSave }: { busy: boolean; error: Error | null; onClearError: () => void; onClose: () => void; onSave: (draft: ZoneDraft) => void }) {
  const { t } = useI18n();
  const wording = useErrorText();
  const close = () => { if (!busy) onClose(); };
  // A failed create moves focus to the field it names, or to the dialog alert.
  const modalRef = useModal<HTMLElement>(true, close, error);
  const [draft, setDraft] = useState(emptyDraft);
  function submit(event: FormEvent) { event.preventDefault(); onSave(draft); }
  // An error naming a field the form shows sits under that field; any other one stays in the dialog as an alert.
  const { notice, inputProps, text: errorText } = fieldErrors<keyof ZoneDraft>(error, ZONE_DRAFT_FIELDS, 'zone', wording);
  const field = (label: string, key: keyof ZoneDraft, required = true) => <label className="block space-y-1.5 text-sm font-medium">{label}<input required={required} value={draft[key]} onChange={event => { setDraft({ ...draft, [key]: event.target.value }); onClearError(); }} {...inputProps(key)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal outline-none focus:ring-2 focus:ring-accent" />{errorText(key)}</label>;
  const numberField = (label: string, key: keyof ZoneDraft) => <label className="block space-y-1.5 text-sm font-medium">{label}<input type="number" min="0" max="2147483647" step="1" required value={draft[key]} onChange={event => { setDraft({ ...draft, [key]: Number(event.target.value) }); onClearError(); }} {...inputProps(key)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] font-normal outline-none focus:ring-2 focus:ring-accent" />{errorText(key)}</label>;
  return createPortal(<div data-modal-layer className="fixed inset-0 z-[100] flex items-center justify-center bg-backdrop backdrop-blur-[2px] p-4" onMouseDown={event => { if (event.target === event.currentTarget) close(); }}><section ref={modalRef} role="dialog" aria-modal="true" aria-labelledby="zone-create-title" tabIndex={-1} className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-panel border border-line bg-surface p-5 shadow-overlay sm:p-6"><h2 id="zone-create-title" className="text-base font-semibold">{t('createZone')}</h2><p className="mt-1 text-sm text-ink-muted">{t('zoneFormHint')}</p><SessionExpiredNotice /><form onSubmit={submit} className="mt-5 space-y-4"><div className="grid gap-4 sm:grid-cols-2">{field(t('zoneName'), 'name')}{field(t('mname'), 'soa_mname')}{field(t('rname'), 'soa_rname')}{numberField(t('refresh'), 'soa_refresh')}{numberField(t('retry'), 'soa_retry')}{numberField(t('expire'), 'soa_expire')}{numberField(t('minimum'), 'soa_minimum')}{numberField(t('soaTtl'), 'soa_ttl')}</div>{notice && <DialogAlert message={notice} />}<div className="flex justify-end gap-2 pt-2"><Button disabled={busy} onClick={close}>{t('cancel')}</Button><Button variant="primary" type="submit" disabled={busy}>{busy ? t('creating') : t('createZone')}</Button></div></form></section></div>, document.body);
}
