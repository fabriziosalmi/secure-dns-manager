import { Fragment, useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';
import { Link, useParams } from 'react-router';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { ArrowLeft, Circle, CircleCheck, Download, Pencil, Plus, Power, Search, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { QueryErrorNotice } from '../components/ui/QueryErrorNotice';
import { api, apiWithEtag, ifMatch, listAll, recordsPath, type DnsRecord, type Zone, zonePath } from '../lib/client';
import { RECORD_SORT_KEYS, restartList, type ListSort, type RecordSortKey } from '../lib/listQuery';
import { useListFilters } from '../hooks/useListFilters';
import { useListSort } from '../hooks/useListSort';
import { SortHeader } from '../components/SortHeader';
import { DnsName, inactiveRowClass, StateLabel } from '../components/TableCells';
import type { MessageKey } from '../i18n/I18nProvider';
import { listErrorText, useServerList } from '../hooks/useServerList';
import { ListFooter } from '../components/ListFooter';
import { TableSkeleton } from '../components/TableSkeleton';
import { CopyButton } from '../components/CopyButton';
import { ZoneDnssecTransfersPanel } from '../components/ZoneDnssecTransfersPanel';
import { DialogAlert } from '../components/ui/DialogAlert';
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
import { decodeRecordFields, encodeRecordFields, isSupportedRecordType, RECORD_INPUTS, RECORD_TYPES, type RecordInputField, type RecordType } from '../lib/recordTypes';
import { validateRecordInput, type RecordValidationIssue } from '../lib/recordValidation';
import { parseTxtPresentation, plainTextToPresentation, presentationToPlainText, splitTxtValue } from '../lib/txtStrings';
import { soaUpdatePayload } from '../lib/soaUpdate';
import { downloadZoneExport, type ZoneExportDocument } from '../lib/zoneExport';

/*
 * Record filters. There is no class filter, and no class column (UX-27):
 * managed zones are IN only (the API refuses every other class, see
 * src/api/validation.rs), so both could only ever show IN. The record form
 * and the delete confirmation still state the class. The API keeps its
 * `class` parameter; the draft checklist uses it.
 */
const RECORD_FILTERS = ['q', 'type', 'active'] as const;
/** Filter choices: the types the UI can write, sorted; a value from the URL is kept as an extra choice. */
const TYPE_CHOICES: readonly string[] = [...RECORD_TYPES].sort();
const INLINE_RECORD_FIELDS = new Set(['name', 'rtype', 'rclass', 'ttl', 'rdata']);
type RecordDraft = { id?: number; name: string; rtype: string; rclass: string; ttl: number; rdata: string; active: boolean };
/**
 * What a 412 (or a 428) leaves behind: the operator's unsent draft and, once
 * read, the server's current version with the ETag of that version. The draft
 * is sent again only when the operator explicitly applies it. `unpinned`: the
 * write went out without a version (428), so the server could not say whether
 * the zone changed.
 */
type Conflict<TDraft, TCurrent> = { draft: TDraft; loading: boolean; unpinned?: boolean; current?: TCurrent | null; etag?: string; error?: string };
const RECORD_FIELDS = [['name', 'name'], ['rtype', 'type'], ['rclass', 'recordClass'], ['ttl', 'ttl'], ['rdata', 'rdata'], ['active', 'status']] as const;
type RecordField = typeof RECORD_FIELDS[number][0];
const SOA_FIELDS = ['soa_mname', 'soa_rname', 'soa_serial', 'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'soa_ttl'] as const;
type SoaField = typeof SOA_FIELDS[number];
const SOA_FIELD_SET: ReadonlySet<string> = new Set(SOA_FIELDS);

/**
 * The fields an applied conflict writes from the draft, and the rows the
 * conflict view shows: those the operator changed (all of them when nothing
 * changed, or when there is no current version to keep). Every other field
 * keeps the server's current value, so applying never reverts a concurrent
 * change the operator was not shown.
 */
function recordConflictFields(base: RecordDraft, conflict: Conflict<RecordDraft, DnsRecord>): RecordField[] {
  const all = RECORD_FIELDS.map(([key]) => key);
  if (!conflict.current) return all;
  const changed = all.filter(key => conflict.draft[key] !== base[key]);
  return changed.length ? changed : all;
}
function soaConflictFields(base: Zone, draft: Partial<Zone>): SoaField[] {
  const sent = SOA_FIELDS.filter(key => draft[key] !== undefined);
  const changed = sent.filter(key => draft[key] !== base[key]);
  return changed.length ? changed : sent;
}
const blankRecord = (zone: string): RecordDraft => ({ name: zone, rtype: 'A', rclass: 'IN', ttl: 3600, rdata: '', active: true });
/** The draft "Add apex NS" opens: owner is the apex, type NS; the operator supplies the nameserver. */
const apexNsRecord = (zone: string): RecordDraft => ({ ...blankRecord(zone), rtype: 'NS' });
/**
 * What activation requires of the records (src/api/zones.rs, update_zone): an
 * active IN NS record whose owner is exactly the apex. The server decides; this
 * only tells the operator which step is still open. It is answered by its own
 * listing (type NS, class IN, active), never by the page of the table on
 * screen, which may not hold the apex NS even when the zone has one.
 */
const APEX_NS_FILTERS = { type: 'NS', class: 'IN', active: 'true' } as const;
/** The order the server lists records in for `sort` (docs/api.md, Pagination), as the table caption says it. */
const RECORD_ORDER: Record<RecordSortKey, readonly [MessageKey, MessageKey]> = {
  name: ['orderRecordsName', 'orderRecordsName'],
  type: ['orderRecordsType', 'orderRecordsType'],
  ttl: ['orderRecordsTtl', 'orderRecordsTtl'],
  active: ['orderRecordsActiveAsc', 'orderRecordsActiveDesc'],
};
const recordOrderText = (t: (key: MessageKey, values?: Record<string, string>) => string, sort: ListSort<RecordSortKey>) =>
  t('recordsOrder', { direction: t(sort.descending ? 'sortDescending' : 'sortAscending'), order: t(RECORD_ORDER[sort.key][sort.descending ? 1 : 0]) });
const asciiLower = (value: string) => value.replace(/[A-Z]/g, letter => letter.toLowerCase());
const hasActiveApexNs = (zone: string, records: readonly DnsRecord[]) => records.some(record =>
  record.active && record.rtype === 'NS' && record.rclass === 'IN' && asciiLower(record.name) === asciiLower(zone));

export function ZoneDetail() {
  const { zone = '' } = useParams();
  const { t } = useI18n();
  const { errorText, errorReport } = useErrorText();
  const { density } = useTableDensity();
  const demo = isDemoMode();
  // The demo, or a role that only reads this zone.
  const readOnly = !useAccess().canWriteZone(zone) || demo;
  const client = useQueryClient();
  // The zone as the SOA form was opened on: what "changed" and "unchanged serial" mean.
  const [soaBase, setSoaBase] = useState<Zone | null>(null);
  const [soaNotice, setSoaNotice] = useState<string | null>(null);
  // A server validation error naming one SOA field, shown under that field.
  const [soaFieldError, setSoaFieldError] = useState<ApiError | null>(null);
  const [soaConflict, setSoaConflict] = useState<Conflict<Partial<Zone>, Zone> | null>(null);
  const [recordDraft, setRecordDraft] = useState<RecordDraft | null>(null);
  // The ETag of the version the record dialog shows: the record as read when
  // Edit opened it, or the zone the page showed when a new record was started.
  // The save is pinned to it, never to a newer version read meanwhile.
  const [recordEtag, setRecordEtag] = useState<string | null>(null);
  // "Add apex NS" opens with owner and type filled in: focus starts on the nameserver to supply.
  const [recordFocusRdata, setRecordFocusRdata] = useState(false);
  const [loadingRecordId, setLoadingRecordId] = useState<number | null>(null);
  const [recordError, setRecordError] = useState<ApiError | null>(null);
  const [recordNotice, setRecordNotice] = useState<string | null>(null);
  const [recordConflict, setRecordConflict] = useState<Conflict<RecordDraft, DnsRecord> | null>(null);
  // The record the delete confirmation names, as read when it opened, and the ETag the delete is pinned to.
  const [deletingRecord, setDeletingRecord] = useState<{ record: DnsRecord; etag: string | null } | null>(null);
  const [loadingDeleteId, setLoadingDeleteId] = useState<number | null>(null);
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  // The zone as the deactivation confirmation opened on: the deactivation is pinned to its ETag.
  const [confirmDisable, setConfirmDisable] = useState<Zone | null>(null);
  const [disableNotice, setDisableNotice] = useState<string | null>(null);
  // The server's reason for refusing activation, kept on the page until the next successful step.
  const [activationNotice, setActivationNotice] = useState<string | null>(null);
  const filters = useListFilters(RECORD_FILTERS);
  const sorting = useListSort(RECORD_SORT_KEYS);
  const zoneQuery = useQuery({ queryKey: ['zone', zone], queryFn: () => api<Zone>(zonePath(zone)), enabled: Boolean(zone) });
  // The sort is a list parameter like the filters: a new one starts the listing again from page 1, and every cursor is sent with it.
  const list = useServerList<DnsRecord>({ queryKey: ['records', zone], path: recordsPath(zone), filters: { ...filters.values, sort: sorting.value }, enabled: Boolean(zone) });
  const recordsQuery = list.query;
  const rows = list.rows;
  const draft =zoneQuery.data !== undefined && !zoneQuery.data.active;
  const apexNsQuery = useQuery({ queryKey: ['apex-ns', zone], queryFn: () => listAll<DnsRecord>(recordsPath(zone), APEX_NS_FILTERS), enabled: Boolean(zone) && draft });
  const tbody = useRef<HTMLTableSectionElement>(null);
  const focusRow = useCallback((index: number) => { tbody.current?.rows[index]?.querySelector<HTMLElement>('th')?.focus(); }, []);
  // Every write changes the zone revision, so loaded record cursors are no
  // longer valid. The record listing is read again in place from page 1 with
  // fresh cursors, as deep as it was shown and holding the record the write
  // touched (`keep`), so "Load more" progress survives an edit (UX-03,
  // useServerList.reload); a zone that changes again meanwhile falls back to
  // page 1 with the restart notice.
  const refresh = (keep?: number) => Promise.all([
    client.invalidateQueries({ queryKey: ['zone', zone] }),
    restartList(client, ['zones']),
    list.reload(keep === undefined ? {} : { keep: record => record.id === keep }),
    client.invalidateQueries({ queryKey: ['apex-ns', zone] }),
  ]);
  // Writes are never retried automatically (docs/api.md, Retries). Each write
  // is pinned to the version its dialog or confirmation showed (MGMT-024). A
  // 412 or a 428 re-reads the zone and hands the decision back to the
  // operator: a dialog shows its draft against the current version, and a
  // confirmation shows what it acts on now, pinned to that version.
  const failedPrecondition = (error: unknown) => error instanceof ApiError && error.status === 428;
  const staleVersion = (error: unknown) => error instanceof ApiError && error.status === 412;
  const readSoaConflict = async (draft: Partial<Zone>, unpinned: boolean) => {
    setSoaConflict({ draft, loading: true, unpinned });
    try {
      const latest = await apiWithEtag<Zone>(zonePath(zone));
      setSoaConflict({ draft, loading: false, unpinned, current: latest.data, etag: latest.etag ?? latest.data.etag });
    } catch (error) {
      setSoaConflict({ draft, loading: false, unpinned, error: errorReport(error, t('notFound')) });
    }
    void refresh();
  };
  // The zone is read before the record, and the record's own response carries
  // the zone version it belongs to: the ETag kept for "apply" is never newer
  // than the values shown, so applying over an unseen change fails with 412.
  const readRecordConflict = async (draft: RecordDraft, unpinned: boolean) => {
    setRecordConflict({ draft, loading: true, unpinned });
    try {
      const latestZone = await apiWithEtag<Zone>(zonePath(zone));
      let current: DnsRecord | null = null;
      let etag = latestZone.etag ?? latestZone.data.etag;
      if (draft.id) {
        try {
          const latest = await apiWithEtag<DnsRecord>(`${recordsPath(zone)}/${draft.id}`);
          current = latest.data;
          etag = latest.etag ?? etag;
        } catch (error) {
          if (!(error instanceof ApiError && error.status === 404)) throw error;
        }
      }
      setRecordConflict({ draft, loading: false, unpinned, current, etag });
    } catch (error) {
      setRecordConflict({ draft, loading: false, unpinned, error: errorReport(error, t('recordLoadFailed')) });
    }
    void refresh();
  };
  const updateSoa = useMutation({
    mutationFn: ({ body, etag }: { body: Partial<Zone>; etag: string | null | undefined }) => api<Zone>(zonePath(zone), { method: 'PATCH', body: JSON.stringify(body), headers: ifMatch(etag) }),
    onSuccess: async () => { closeSoa(); setActivationNotice(null); await refresh(); toast.success(t('updateZone')); },
    onError: async (error, { body }) => {
      // A rejected token is explained in the dialog, with the draft kept (SessionExpiredNotice).
      if (isSessionExpiredError(error)) return;
      if (staleVersion(error) || failedPrecondition(error)) { setSoaNotice(null); setSoaFieldError(null); await readSoaConflict(body, failedPrecondition(error)); return; }
      setSoaConflict(null);
      if (error instanceof ApiError && error.field && SOA_FIELD_SET.has(error.field)) { setSoaFieldError(error); return; }
      setSoaNotice(errorReport(error));
    },
  });
  const setZoneActive = useMutation({
    mutationFn: ({ active, etag }: { active: boolean; confirmed: boolean; etag: string | null | undefined }) => api<Zone>(zonePath(zone), { method: 'PATCH', body: JSON.stringify({ active }), headers: ifMatch(etag) }),
    onSuccess: async () => { setConfirmDisable(null); setDisableNotice(null); setActivationNotice(null); await refresh(); toast.success(t('updateZone')); },
    onError: async (error, { confirmed }) => {
      if (isSessionExpiredError(error)) return;
      const reread = staleVersion(error) || failedPrecondition(error);
      if (reread) await refresh();
      const message = failedPrecondition(error) ? t('preconditionRequired') : staleVersion(error) ? t('zoneChangedRetry') : errorReport(error);
      // Deactivation fails inside its confirmation, which is then pinned to the
      // zone as read again and shown on the page; activation fails in the
      // checklist, with the server's own reason, and the next click is pinned
      // to the zone the page shows then.
      if (confirmed) {
        if (reread) setConfirmDisable(shown => client.getQueryData<Zone>(['zone', zone]) ?? shown);
        setDisableNotice(message);
      } else setActivationNotice(message);
    },
  });
  const saveRecord = useMutation({
    mutationFn: ({ record, etag }: { record: RecordDraft; etag: string | null | undefined }) => {
      // The draft may be a full DnsRecord (zone_id included); the API rejects unknown fields.
      const { id, name, rtype, rclass, ttl, rdata, active } = record;
      const body = { name, rtype, rclass, ttl, rdata, active };
      return api<DnsRecord>(id ? `${recordsPath(zone)}/${id}` : recordsPath(zone), { method: id ? 'PUT' : 'POST', body: JSON.stringify(body), headers: ifMatch(etag) });
    },
    onSuccess: async saved => { closeRecord(); setActivationNotice(null); await refresh(saved?.id); toast.success(t('recordSaved')); },
    onError: async (error, { record }) => {
      if (isSessionExpiredError(error)) return;
      if (staleVersion(error) || failedPrecondition(error)) { setRecordNotice(null); setRecordError(null); await readRecordConflict(record, failedPrecondition(error)); return; }
      setRecordConflict(null);
      // Only a field the form shows can carry the error inline; any other one stays visible in the dialog.
      if (error instanceof ApiError && error.field && INLINE_RECORD_FIELDS.has(error.field)) setRecordError(error); else setRecordNotice(errorReport(error));
    },
  });
  const deleteRecord = useMutation({
    mutationFn: ({ id, etag }: { id: number; etag: string | null }) => api<void>(`${recordsPath(zone)}/${id}?confirm=${id}`, { method: 'DELETE', headers: ifMatch(etag) }),
    onSuccess: async () => { setDeletingRecord(null); setDeleteNotice(null); setActivationNotice(null); await refresh(); toast.success(t('recordDeleted')); },
    onError: async (error, { id }) => {
      if (isSessionExpiredError(error)) return;
      if (!staleVersion(error) && !failedPrecondition(error)) { setDeleteNotice(errorReport(error)); return; }
      await refresh();
      // Keep the confirmation naming the record as it is now, not as it was,
      // pinned to the version of that read: read it from the server, since the
      // table may not have loaded its page.
      let latest: { data: DnsRecord; etag: string | null } | null = null;
      try {
        latest = await apiWithEtag<DnsRecord>(`${recordsPath(zone)}/${id}`);
      } catch (readError) {
        if (!(readError instanceof ApiError && readError.status === 404)) { setDeleteNotice(errorReport(readError, t('recordLoadFailed'))); return; }
      }
      if (!latest) { setDeletingRecord(null); setDeleteNotice(null); toast.error(t('recordNoLongerExists')); return; }
      setDeletingRecord({ record: latest.data, etag: latest.etag });
      setDeleteNotice(failedPrecondition(error) ? t('preconditionRequired') : t('zoneChangedRetry'));
    },
  });
  function closeSoa() { setSoaBase(null); setSoaNotice(null); setSoaFieldError(null); setSoaConflict(null); }
  function closeRecord() { setRecordDraft(null); setRecordEtag(null); setRecordFocusRdata(false); setRecordError(null); setRecordNotice(null); setRecordConflict(null); }
  const discardRecordConflict = () => { closeRecord(); void refresh(); };
  const discardSoaConflict = () => { closeSoa(); void refresh(); };
  const applyRecordConflict = () => {
    if (!recordDraft || !recordConflict || recordConflict.loading || !recordConflict.etag) return;
    const { draft, current } = recordConflict;
    const fields = recordConflictFields(recordDraft, recordConflict);
    const take = (key: RecordField) => fields.includes(key) ? draft : current!;
    // A record deleted meanwhile can only be created again, never updated.
    const record: RecordDraft = current
      ? { id: current.id, name: take('name').name, rtype: take('rtype').rtype, rclass: take('rclass').rclass, ttl: take('ttl').ttl, rdata: take('rdata').rdata, active: take('active').active }
      : { ...draft, id: undefined };
    saveRecord.mutate({ record, etag: recordConflict.etag });
  };
  const applySoaConflict = () => {
    if (!soaBase || !soaConflict || soaConflict.loading || !soaConflict.etag) return;
    const body = Object.fromEntries(soaConflictFields(soaBase, soaConflict.draft).map(key => [key, soaConflict.draft[key]])) as Partial<Zone>;
    updateSoa.mutate({ body, etag: soaConflict.etag });
  };
  const exportZone = useMutation({
    mutationFn: () => api<ZoneExportDocument>(`${zonePath(zone)}/export`),
    onSuccess: document => {
      try {
        downloadZoneExport(document);
        toast.success(t('zoneExportReady', { count: document.records.length }));
      } catch {
        toast.error(t('zoneExportFailed'));
      }
    },
    onError: error => toast.error(error instanceof ApiError && error.status === 413 ? t('zoneExportTooLarge') : errorReport(error, t('zoneExportFailed'))),
  });
  const typeChoices = filters.values.type && !TYPE_CHOICES.includes(filters.values.type) ? [filters.values.type, ...TYPE_CHOICES] : TYPE_CHOICES;
  const searchError = recordsQuery.error instanceof ApiError && recordsQuery.error.status === 400 && recordsQuery.error.field === 'q' ? errorText(recordsQuery.error) : null;
  const listError = recordsQuery.isError && recordsQuery.data === undefined && !searchError;
  const openRecord = async (record: DnsRecord) => {
    closeRecord();
    if (demo) {
      setRecordDraft({ ...record });
      return;
    }
    setLoadingRecordId(record.id);
    try {
      const detail = await apiWithEtag<DnsRecord>(`${recordsPath(zone)}/${record.id}`);
      setRecordDraft({ ...detail.data });
      setRecordEtag(detail.etag);
    } catch (error) {
      toast.error(errorReport(error, t('recordLoadFailed')));
    } finally {
      setLoadingRecordId(null);
    }
  };
  // The delete confirmation names the record as read when it opens, and the delete is pinned to that read.
  const openDelete = async (record: DnsRecord) => {
    setDeleteNotice(null);
    setLoadingDeleteId(record.id);
    try {
      const latest = await apiWithEtag<DnsRecord>(`${recordsPath(zone)}/${record.id}`);
      setDeletingRecord({ record: latest.data, etag: latest.etag });
    } catch (error) {
      if (error instanceof ApiError && error.status === 404) { toast.error(t('recordNoLongerExists')); void refresh(); }
      else toast.error(errorReport(error, t('recordLoadFailed')));
    } finally {
      setLoadingDeleteId(null);
    }
  };
  const current = zoneQuery.data;
  // A new record is pinned to the zone version the page showed when its dialog opened.
  const openNewRecord = (draft: RecordDraft, focusRdata = false) => { closeRecord(); setRecordDraft(draft); setRecordEtag(current?.etag ?? null); setRecordFocusRdata(focusRdata); };
  // Activation is pinned to the zone version the page shows when it is clicked.
  const activate = () => { setActivationNotice(null); setZoneActive.mutate({ active: true, confirmed: false, etag: current?.etag }); };

  if (zoneQuery.isPending) return <p role="status" className="py-12 text-center text-sm text-ink-muted">{t('loadingZone')}</p>;
  if (!current) return <div className="space-y-4"><Link to="/" className="inline-flex items-center gap-2 text-sm text-accent"><ArrowLeft className="h-4 w-4" />{t('backToZones')}</Link>{zoneQuery.isError ? <QueryErrorNotice message={errorReport(zoneQuery.error, t('notFound'))} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={zoneQuery.isFetching} onRetry={() => { void zoneQuery.refetch(); }} /> : <p role="alert" className="rounded-control border border-danger-line bg-danger-subtle p-4 text-sm text-danger">{t('notFound')}</p>}</div>;

  return (
    <div className="space-y-6">
      <Link to="/" className="inline-flex items-center gap-2 text-sm font-medium text-ink-muted hover:text-accent"><ArrowLeft className="h-4 w-4" />{t('backToZones')}</Link>
      <PageHeader eyebrow={t('authoritativeZone')} title={current.name} titleAction={<CopyButton value={current.name} what={t('copyWhatZoneName', { name: current.name })} />} description={t('recordsDescription')} actions={!demo && <>
        <Button icon={<Download />} title={t('zoneExportHint')} disabled={exportZone.isPending} onClick={() => exportZone.mutate()}>{t('exportZone')}</Button>
        {!readOnly && <Button icon={<Pencil />} onClick={() => { closeSoa(); setSoaBase(current); }}>{t('editSoa')}</Button>}
        {/* An inactive zone is activated from its checklist only: one activation control per page. */}
        {!readOnly && current.active && <Button variant="danger-outline" icon={<Power />} disabled={setZoneActive.isPending} onClick={() => { setDisableNotice(null); setConfirmDisable(current); }}>{t('deactivateZone')}</Button>}
        {!readOnly && <Button variant="primary" icon={<Plus />} onClick={() => openNewRecord(blankRecord(current.name))}>{t('newRecord')}</Button>}
      </>} />
      {zoneQuery.isRefetchError && <QueryErrorNotice compact message={errorReport(zoneQuery.error, t('notFound'))} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={zoneQuery.isFetching} onRetry={() => { void zoneQuery.refetch(); }} />}
      {!current.active && <DraftChecklist zone={current} apexNsReady={apexNsQuery.data === undefined ? undefined : hasActiveApexNs(current.name, apexNsQuery.data)} readOnly={readOnly} activating={setZoneActive.isPending} notice={activationNotice} onAddApexNs={() => openNewRecord(apexNsRecord(current.name), true)} onActivate={activate} />}
      <Section title={t('soa')} description={t('serialAutoAdvance')}>
        <div className="grid gap-x-8 gap-y-4 sm:grid-cols-2 lg:grid-cols-4">{([
          ['soa_mname', t('mname'), current.soa_mname], ['soa_rname', t('rname'), current.soa_rname], ['soa_serial', t('soaSerial'), current.soa_serial], ['soa_ttl', t('ttl'), `${current.soa_ttl} s`],
          ['soa_refresh', t('refresh'), `${current.soa_refresh} s`], ['soa_retry', t('retry'), `${current.soa_retry} s`], ['soa_expire', t('expire'), `${current.soa_expire} s`], ['soa_minimum', t('minimum'), `${current.soa_minimum} s`],
        ] as const).map(([key, label, value]) => <div key={key}><p className="text-xs text-ink-muted">{label}</p>{key === 'soa_serial'
          ? <div className="mt-1 flex items-center gap-1"><p data-soa-field={key} className="break-all font-mono text-sm">{value}</p><CopyButton className="-my-1" value={String(current.soa_serial)} what={t('copyWhatSoaSerial')} /></div>
          : <p data-soa-field={key} className="mt-1 break-all font-mono text-sm">{value}</p>}</div>)}</div>
        <div className="mt-5"><Badge data-zone-state={current.active ? 'active' : 'inactive'} tone={current.active ? 'success' : 'neutral'}>{current.active ? t('active') : t('inactive')}</Badge></div>
      </Section>
      <Section title={t('records')} flush>
        <div className="flex flex-wrap items-start gap-2 px-4 pb-3 sm:px-5">
          <div className="min-w-[12rem] flex-1"><label className="relative block"><span className="sr-only">{t('searchRecords')}</span><Search aria-hidden="true" className="absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-ink-subtle" /><input type="search" value={filters.search} onChange={event => filters.setSearch(event.target.value)} placeholder={t('searchRecords')} aria-invalid={Boolean(searchError)} aria-describedby={searchError ? 'record-search-error' : undefined} className="h-8 w-full rounded-control border border-line bg-surface-muted pl-9 pr-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent" /></label>{searchError && <p id="record-search-error" role="alert" className="mt-1 text-xs text-danger">{searchError}</p>}</div>
          <label className="sr-only" htmlFor="record-type-filter">{t('type')}</label><select id="record-type-filter" value={filters.values.type} onChange={event => filters.setFilter('type', event.target.value)} className="h-8 rounded-control border border-line bg-surface-muted px-2.5 text-[13px]"><option value="">{t('allTypes')}</option>{typeChoices.map(type => <option key={type}>{type}</option>)}</select>
          <label className="sr-only" htmlFor="record-status-filter">{t('status')}</label><select id="record-status-filter" value={filters.values.active} onChange={event => filters.setFilter('active', event.target.value)} className="h-8 rounded-control border border-line bg-surface-muted px-2.5 text-[13px]"><option value="">{t('allStatuses')}</option><option value="true">{t('recordActive')}</option><option value="false">{t('recordOff')}</option></select>
          {filters.active && <Button variant="ghost" size="sm" onClick={event => { const bar = event.currentTarget.parentElement; returnFocus(event.currentTarget, { fallback: () => bar?.querySelector<HTMLElement>('input[type="search"]') ?? null }); filters.clear(); }}>{t('clearFilters')}</Button>}
        </div>
        {recordsQuery.isPending && !searchError ? <TableSkeleton label={t('loadingRecords')} columns={[{ label: t('name'), className: 'w-[23%]' }, { label: t('type'), className: 'w-[14%]' }, { label: t('ttl'), className: 'w-[8%]' }, { label: t('value'), className: 'w-[29%]' }, { label: t('status'), className: 'w-[12%]' }, { label: t('actions'), className: 'w-[14%]' }]} />
          : searchError ? null
          : listError ? <div className="px-5 pb-5"><QueryErrorNotice message={listErrorText(recordsQuery.error, t('recordsUnavailable'), errorReport)} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={recordsQuery.isFetching} onRetry={() => { void recordsQuery.refetch(); }} /></div>
            : <>
              {recordsQuery.isRefetchError && <div className="px-5 pb-3"><QueryErrorNotice compact message={listErrorText(recordsQuery.error, t('recordsUnavailable'), errorReport)} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={recordsQuery.isFetching} onRetry={() => { void list.restart(); }} /></div>}
              {rows.length === 0 ? (filters.active ? <p role="status" className="px-5 pb-5 text-sm text-ink-muted">{t('noRecordMatch')}</p> : <div className="mx-5 mb-5 rounded-control border border-dashed border-line p-8 text-center"><p className="text-sm" role="status">{t('zoneHasNoRecords')}</p>{!readOnly && <Button className="mt-4" variant="secondary" icon={<Plus />} onClick={() => openNewRecord(blankRecord(current.name))}>{t('addRecord')}</Button>}</div>)
                : <>{sorting.sort && <p id="records-order" data-list-order className="px-4 pb-2 text-xs text-ink-subtle sm:px-5">{recordOrderText(t, sorting.sort)}</p>}<div className="data-table overflow-x-auto" data-stack="records" data-density={density} aria-busy={recordsQuery.isFetching || list.reloading}><table role="table" data-records-table aria-describedby={sorting.sort ? 'records-order' : undefined} className="w-full table-fixed text-left text-sm md:min-w-[640px]"><thead role="rowgroup"><tr role="row">
                  <SortHeader column="name" label={t('name')} sort={sorting.sort} onSort={sorting.toggle} className="w-[23%]" />
                  <SortHeader column="type" label={t('type')} sort={sorting.sort} onSort={sorting.toggle} className="w-[14%]" />
                  <SortHeader column="ttl" label={t('ttl')} sort={sorting.sort} onSort={sorting.toggle} className="w-[8%]" />
                  <th scope="col" role="columnheader" className="w-[29%]">{t('value')}</th>
                  <SortHeader column="active" label={t('status')} sort={sorting.sort} onSort={sorting.toggle} className="w-[12%] text-center" center />
                  <th scope="col" role="columnheader" className="w-[14%] text-center"><span className="sr-only">{t('actions')}</span></th>
        </tr></thead><tbody role="rowgroup" ref={tbody} className="divide-y divide-line-subtle">{rows.map(record => <tr role="row" key={record.id} data-record-id={record.id} data-inactive={record.active ? undefined : ''} className={record.active ? 'hover:bg-surface-muted/60' : inactiveRowClass}>
                  <th role="rowheader" scope="row" data-col="name" aria-labelledby={`record-name-${record.id}`} tabIndex={-1} className="break-words font-mono text-xs font-medium outline-none focus-visible:ring-2 focus-visible:ring-accent"><span id={`record-name-${record.id}`}><DnsName name={record.name} /></span><CopyButton className="-my-1 ml-1" value={record.name} what={t('copyWhatRecordName', { name: record.name })} /></th>
                  <td role="cell" data-col="type"><Badge tone={record.active ? 'accent' : 'neutral'} className="max-w-full whitespace-normal [overflow-wrap:anywhere]">{record.rtype}</Badge></td>
                  <td role="cell" data-col="ttl" className="text-xs tabular-nums"><span aria-hidden="true" className="md:hidden">{t('ttl')} </span>{record.ttl}s</td>
                  <td role="cell" data-col="value" className="break-all font-mono text-xs">{record.rdata}<CopyButton className="-my-1 ml-1" value={record.rdata} what={t('copyWhatRdata', { name: record.name, type: record.rtype })} /></td>
                  <td role="cell" data-col="status" className="text-center"><StateLabel active={record.active} label={record.active ? t('recordActive') : t('recordOff')} /></td>
                  <td role="cell" data-col="actions">{!readOnly && <div className="flex justify-center gap-1"><Button aria-label={`${t('edit')} ${record.name} ${record.rtype}`} title={t('edit')} size="sm" className="w-8 px-0 md:h-7 md:w-7" icon={<Pencil />} disabled={loadingRecordId === record.id} onClick={() => { void openRecord(record); }} /><Button aria-label={`${t('delete')} ${record.name} ${record.rtype}`} title={t('delete')} size="sm" className="w-8 px-0 md:h-7 md:w-7" variant="danger-outline" icon={<Trash2 />} disabled={loadingDeleteId === record.id} onClick={() => { void openDelete(record); }} /></div>}</td>
                </tr>)}</tbody></table></div>
                <ListFooter loaded={rows.length} hasMore={list.hasMore} loadingMore={list.loadingMore} moreError={list.moreError} restartedNotice={list.restartedNotice} loadMoreLabel={t('loadMoreRecords')} fallbackError={t('recordsUnavailable')} onLoadMore={list.loadMore} onRestart={list.restart} focusRow={focusRow} /></>}
            </>}
      </Section>
      <ZoneDnssecTransfersPanel zoneName={current.name} demo={demo} />
      {soaBase && <SoaDialog zone={soaBase} busy={updateSoa.isPending} notice={soaNotice} fieldError={soaFieldError} conflict={soaConflict} onClearNotice={() => { setSoaNotice(null); setSoaFieldError(null); }} onClose={closeSoa} onSave={body => { setSoaNotice(null); setSoaFieldError(null); updateSoa.mutate({ body, etag: soaBase.etag }); }} onDiscard={discardSoaConflict} onApply={applySoaConflict} />}
      {recordDraft && <RecordDialog initial={recordDraft} focusRdata={recordFocusRdata} zoneName={current.name} busy={saveRecord.isPending} apiError={recordError} notice={recordNotice} conflict={recordConflict} onClearApiError={() => { setRecordError(null); setRecordNotice(null); }} onClose={closeRecord} onSave={record => { setRecordNotice(null); saveRecord.mutate({ record, etag: recordEtag }); }} onDiscard={discardRecordConflict} onApply={applyRecordConflict} />}
      {deletingRecord && <ConfirmDialog title={t('confirmDeleteRecord')} body={<RecordDeleteSummary record={deletingRecord.record} />} confirmLabel={t('delete')} pendingLabel={t('deleting')} cancelLabel={t('cancel')} destructive busy={deleteRecord.isPending} error={deleteNotice} onCancel={() => { setDeletingRecord(null); setDeleteNotice(null); }} onConfirm={() => { setDeleteNotice(null); deleteRecord.mutate({ id: deletingRecord.record.id, etag: deletingRecord.etag }); }} />}
      {confirmDisable && <ConfirmDialog title={t('confirmDeactivateZone')} body={t('deactivateZoneConfirm', { name: current.name })} confirmLabel={t('deactivate')} pendingLabel={t('deactivating')} cancelLabel={t('cancel')} destructive busy={setZoneActive.isPending} error={disableNotice} onCancel={() => { setConfirmDisable(null); setDisableNotice(null); }} onConfirm={() => { setDisableNotice(null); setZoneActive.mutate({ active: false, confirmed: true, etag: confirmDisable.etag }); }} />}
    </div>
  );
}

/**
 * Activation checklist for an inactive zone (UI-011): the steps that lead to
 * activation, each marked done or still open, with the zone's serving state
 * and committed SOA serial as last read from the server. Activation is never
 * blocked here: the server validates it, and its exact reason for refusing is
 * shown in place. The zone object does not say whether an inactive zone was
 * ever active (a new draft and a deactivated zone read the same), so the copy
 * is true for both. This is the page's only activation control.
 */
function DraftChecklist({ zone, apexNsReady, readOnly, activating, notice, onAddApexNs, onActivate }: { zone: Zone; apexNsReady: boolean | undefined; readOnly: boolean; activating: boolean; notice: string | null; onAddApexNs: () => void; onActivate: () => void }) {
  const { t } = useI18n();
  const step = (id: string, done: boolean, label: string, hint: string, action?: ReactNode) => <li data-step={id} data-state={done ? 'done' : 'pending'} className="flex flex-wrap items-start gap-3">
    <span aria-hidden="true" className={done ? 'mt-0.5 inline-flex text-success' : 'mt-0.5 inline-flex text-ink-subtle'}>{done ? <CircleCheck className="h-4 w-4" /> : <Circle className="h-4 w-4" />}</span>
    <div className="min-w-0 flex-1"><p className="text-sm font-medium">{label} <Badge tone={done ? 'success' : 'neutral'}>{done ? t('stepDone') : t('stepPending')}</Badge></p><p className="mt-0.5 text-xs text-ink-muted">{hint}</p></div>
    {action}
  </li>;
  return <Section title={t('onboardingTitle')} description={t('onboardingDescription')}>
    <div data-onboarding className="space-y-4">
      <dl className="grid gap-x-8 gap-y-3 sm:grid-cols-2">
        <div><dt className="text-xs text-ink-muted">{t('servingState')}</dt><dd data-onboarding-state={zone.active ? 'active' : 'inactive'} className="mt-1 text-sm">{zone.active ? t('servingActive') : t('servingInactive')}</dd></div>
        <div><dt className="text-xs text-ink-muted">{t('committedSerial')}</dt><dd data-onboarding-serial className="mt-1 font-mono text-sm tabular-nums">{zone.soa_serial}</dd></div>
      </dl>
      <ol className="space-y-3">
        {step('draft', true, t('onboardingDraftCreated'), t('onboardingDraftHint'))}
        {step('apex-ns', apexNsReady === true, t('onboardingApexNs', { name: zone.name }), apexNsReady === undefined ? t('loadingRecords') : t('onboardingApexNsHint'), !readOnly && !apexNsReady ? <Button size="sm" icon={<Plus />} onClick={onAddApexNs}>{t('addApexNs')}</Button> : undefined)}
        {step('activate', zone.active, t('onboardingActivate'), t('onboardingActivateHint'), !readOnly ? <Button size="sm" icon={<Power />} disabled={activating} onClick={event => { returnFocus(event.currentTarget); onActivate(); }}>{activating ? t('activating') : t('activateZone')}</Button> : undefined)}
      </ol>
      {notice && <DialogAlert title={t('activationRefused')} message={notice} />}
    </div>
  </Section>;
}

/** `problem`: the dialog's current failure; each new one takes focus (first invalid field, else the alert). */
function Modal({ title, busy, problem, onClose, children }: { title: string; busy: boolean; problem?: unknown; onClose: () => void; children: ReactNode }) {
  const close = () => { if (!busy) onClose(); };
  const modalRef = useModal<HTMLElement>(true, close, problem);
  return createPortal(<div data-modal-layer className="fixed inset-0 z-[100] flex items-center justify-center bg-backdrop backdrop-blur-[2px] p-4" onMouseDown={event => { if (event.target === event.currentTarget) close(); }}><section ref={modalRef} role="dialog" aria-modal="true" aria-labelledby="modal-title" tabIndex={-1} className="max-h-[92vh] w-full max-w-xl overflow-y-auto rounded-panel border border-line bg-surface p-5 shadow-overlay sm:p-6"><h2 id="modal-title" className="text-base font-semibold">{title}</h2><SessionExpiredNotice />{children}</section></div>, document.body);
}

type ConflictRow = { key: string; label: string; current: string; draft: string };

/**
 * Replaces a dialog's form after a 412: the stale draft cannot be resubmitted
 * from here, only discarded or explicitly applied over the version shown.
 */
function ConflictView({ conflict, intro, rows, applyLabel, busy, onDiscard, onApply }: { conflict: Conflict<unknown, unknown>; intro: string; rows: ConflictRow[]; applyLabel: string; busy: boolean; onDiscard: () => void; onApply: () => void }) {
  const { t } = useI18n();
  const summary = useRef<HTMLDivElement>(null);
  // The form, and the Save button that had focus, are gone: keep focus in the dialog.
  useEffect(() => { summary.current?.focus(); }, []);
  const ready = !conflict.loading && !conflict.error && Boolean(conflict.etag);
  return <div className="mt-5 space-y-4" data-conflict-view>
    <div ref={summary} tabIndex={-1} role="alert" className="rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger outline-none"><p className="font-semibold">{conflict.unpinned ? t('conflictUnpinnedTitle') : t('conflictTitle')}</p><p className="mt-1">{intro}</p></div>
    {conflict.loading ? <p role="status" className="text-sm text-ink-muted">{t('conflictLoading')}</p> : conflict.error ? <DialogAlert message={t('conflictLoadFailed', { message: conflict.error })} /> : <div className="overflow-x-auto"><table className="w-full table-fixed text-left text-sm"><thead className="text-xs text-ink-muted"><tr><th scope="col" className="w-[24%] py-2 pr-2">{t('field')}</th><th scope="col" className="py-2 pr-2">{t('conflictCurrent')}</th><th scope="col" className="py-2">{t('conflictYours')}</th></tr></thead><tbody className="divide-y divide-line-subtle">{rows.map(row => <tr key={row.key} data-conflict-field={row.key}><th scope="row" className="py-2 pr-2 font-medium">{row.label}</th><td className="break-all py-2 pr-2 font-mono text-xs">{row.current}</td><td className="break-all py-2 font-mono text-xs">{row.draft}</td></tr>)}</tbody></table></div>}
    <div className="flex flex-wrap justify-end gap-2 pt-2"><Button disabled={busy} onClick={onDiscard}>{t('conflictDiscard')}</Button>{ready && <Button variant="primary" disabled={busy} onClick={onApply}>{busy ? t('saving') : applyLabel}</Button>}</div>
  </div>;
}

function SoaDialog({ zone, busy, notice, fieldError, conflict, onClearNotice, onClose, onSave, onDiscard, onApply }: { zone: Zone; busy: boolean; notice: string | null; fieldError: ApiError | null; conflict: Conflict<Partial<Zone>, Zone> | null; onClearNotice: () => void; onClose: () => void; onSave: (body: Partial<Zone>) => void; onDiscard: () => void; onApply: () => void }) {
  const { t } = useI18n();
  const wording = useErrorText();
  const [draft, setDraft] = useState({ soa_mname: zone.soa_mname, soa_rname: zone.soa_rname, soa_serial: zone.soa_serial, soa_refresh: zone.soa_refresh, soa_retry: zone.soa_retry, soa_expire: zone.soa_expire, soa_minimum: zone.soa_minimum, soa_ttl: zone.soa_ttl });
  const numeric = ['soa_serial', 'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'soa_ttl'] as const;
  const label = (key: SoaField) => key === 'soa_mname' ? t('mname') : key === 'soa_rname' ? t('rname') : key === 'soa_serial' ? t('soaSerial') : t(key.replace('soa_', '') as 'refresh' | 'retry' | 'expire' | 'minimum' | 'ttl');
  function submit(event: FormEvent) { event.preventDefault(); onSave(soaUpdatePayload(draft, zone.soa_serial)); }
  // A server error naming a SOA field sits under that field, as in the create-zone dialog.
  const { inputProps, text: errorText } = fieldErrors<SoaField>(fieldError, SOA_FIELD_SET, 'soa', wording);
  const conflictRows = (): ConflictRow[] => conflict
    ? soaConflictFields(zone, conflict.draft).map(key => ({ key, label: label(key), current: conflict.current ? String(conflict.current[key]) : t('conflictAbsent'), draft: String(conflict.draft[key]) }))
    : [];
  return <Modal title={t('editSoa')} busy={busy} problem={fieldError ?? notice} onClose={onClose}>{conflict ? <ConflictView conflict={conflict} intro={t('conflictSoaHint')} rows={conflictRows()} applyLabel={t('conflictApply')} busy={busy} onDiscard={onDiscard} onApply={onApply} /> : <form onSubmit={submit} className="mt-5 space-y-4"><div className="grid gap-4 sm:grid-cols-2">{(['soa_mname', 'soa_rname'] as const).map(key => <label key={key} className="block space-y-1.5 text-sm font-medium">{label(key)}<input required value={draft[key]} onChange={event => { setDraft({ ...draft, [key]: event.target.value }); onClearNotice(); }} {...inputProps(key)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal" />{errorText(key)}</label>)}{numeric.map(key => <label key={key} className="block space-y-1.5 text-sm font-medium">{label(key)}<input type="number" min="0" max={key === 'soa_serial' ? 4_294_967_295 : 2_147_483_647} step="1" required value={draft[key]} onChange={event => { setDraft({ ...draft, [key]: Number(event.target.value) }); onClearNotice(); }} {...inputProps(key)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] font-normal" />{errorText(key)}</label>)}</div>{notice && <DialogAlert message={notice} />}<div className="flex justify-end gap-2"><Button disabled={busy} onClick={onClose}>{t('cancel')}</Button><Button variant="primary" type="submit" disabled={busy}>{busy ? t('saving') : t('save')}</Button></div></form>}</Modal>;
}

const RDATA_PREVIEW_LENGTH = 120;

/** Names the exact record a delete removes: an RRset can hold many records with the same owner and type. */
function RecordDeleteSummary({ record }: { record: DnsRecord }) {
  const { t } = useI18n();
  const truncated = record.rdata.length > RDATA_PREVIEW_LENGTH;
  return <><p>{t('deleteRecordConfirm', { name: record.name, type: record.rtype })}</p><dl className="mt-3 grid grid-cols-[auto_minmax(0,1fr)] gap-x-4 gap-y-1">{[[t('name'), record.name], [t('type'), record.rtype], [t('recordClass'), record.rclass], [t('ttl'), `${record.ttl} s`]].map(([label, value]) => <Fragment key={label}><dt className="text-ink-subtle">{label}</dt><dd className="break-all font-mono text-xs text-ink">{value}</dd></Fragment>)}<dt className="text-ink-subtle">{t('rdata')}</dt><dd data-record-rdata className="break-all font-mono text-xs text-ink" title={truncated ? record.rdata : undefined}>{truncated ? <><span aria-hidden="true">{`${record.rdata.slice(0, RDATA_PREVIEW_LENGTH)}…`}</span><span className="sr-only">{record.rdata}</span></> : record.rdata}</dd></dl></>;
}

// TXT holds one or more RFC 1035 character-strings of up to 255 octets. The
// panel shows the octets of each string the server will store, warns (without
// blocking) when one logical value spans several strings, and splits a long
// value at 255-octet boundaries.
function TxtStringsPanel({ text, onSplit }: { text: string; onSplit?: (value: string) => void }) {
  const { t } = useI18n();
  if (text.trimStart().startsWith('\\#')) return null;
  const parsed = parseTxtPresentation(text);
  return <div data-txt-panel className="space-y-1.5">
    {parsed.ok && <ul data-txt-octets className="flex flex-wrap gap-x-4 gap-y-1 text-xs font-normal text-ink-subtle">{parsed.strings.map((string, index) => <li key={index}>{t('txtOctets', { index: String(index + 1), octets: String(string.length) })}</li>)}</ul>}
    {parsed.ok && parsed.strings.length > 1 && <p data-txt-warning role="status" className="text-xs font-normal text-warning-ink">{t('txtSeveralStrings', { count: String(parsed.strings.length) })}</p>}
    {onSplit && text.trim() !== '' && <Button size="sm" onClick={() => onSplit(splitTxtValue(text))}>{t('txtSplit')}</Button>}
  </div>;
}

/**
 * The TXT value. In text mode the operator types the value as it should be
 * read, and the form stores its exact UTF-8 octets in quoted, escaped strings
 * of at most 255 octets; nobody has to write DNS quoting for an SPF policy or
 * a DKIM key. DNS format edits the character-strings themselves. A stored
 * value opens as text only when typing it back gives exactly the same
 * strings; otherwise its boundaries are its own and it stays in DNS format.
 */
function TxtValueField({ label, value, invalid, describedBy, onChange }: { label: string; value: string; invalid: boolean; describedBy: string; onChange: (presentation: string) => void }) {
  const { t } = useI18n();
  const asText = value === '' ? '' : presentationToPlainText(value);
  const [mode, setMode] = useState<'text' | 'dns'>(asText === null ? 'dns' : 'text');
  const [plain, setPlain] = useState(asText ?? '');
  const textAvailable = mode === 'text' || value.trim() === '' || asText !== null;
  const choose = (next: 'text' | 'dns') => {
    if (next === mode || (next === 'text' && !textAvailable)) return;
    if (next === 'text') setPlain(asText ?? '');
    setMode(next);
  };
  const option = (id: 'text' | 'dns', text: string, disabled = false) => <label className={`inline-flex items-center gap-1.5 text-xs font-medium ${disabled ? 'text-ink-subtle' : ''}`}><input type="radio" name="txt-input-mode" value={id} checked={mode === id} disabled={disabled} onChange={() => choose(id)} />{text}</label>;
  return <div data-txt-field={mode} className="space-y-2">
    <div role="radiogroup" aria-label={t('txtInputMode')} className="flex flex-wrap items-center gap-4">{option('text', t('txtModeText'), !textAvailable)}{option('dns', t('txtModeDns'))}</div>
    {!textAvailable && <p data-txt-text-unavailable className="text-xs font-normal text-ink-subtle">{t('txtTextUnavailable')}</p>}
    {mode === 'text'
      ? <label className="block space-y-1.5 text-sm font-medium">{label}<textarea id="record-rdata-text" rows={3} value={plain} onChange={event => { setPlain(event.target.value); onChange(plainTextToPresentation(event.target.value)); }} placeholder={t('exampleValue', { value: 'v=spf1 mx -all' })} aria-invalid={invalid} aria-describedby={describedBy} className="w-full rounded-control border border-line bg-surface-muted px-2.5 py-2 font-mono text-[13px] font-normal" /></label>
      : <label className="block space-y-1.5 text-sm font-medium">{t('txtPresentation')}<input id="record-rdata-text" value={value} onChange={event => onChange(event.target.value)} placeholder={t('exampleValue', { value: '"part one" "part two"' })} aria-invalid={invalid} aria-describedby={describedBy} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal" /></label>}
    <TxtStringsPanel text={value} onSplit={mode === 'dns' ? onChange : undefined} />
  </div>;
}

/** RDATA inputs of a type with nothing typed yet. */
const blankFields = (rtype: string): Record<string, string> => {
  const type = RECORD_TYPES.find(candidate => candidate === rtype);
  return type ? Object.fromEntries(RECORD_INPUTS[type].fields.map(field => [field.key, ''])) : { rdata: '' };
};

function RecordDialog({ initial, focusRdata = false, zoneName, busy, apiError, notice, conflict, onClearApiError, onClose, onSave, onDiscard, onApply }: { initial: RecordDraft; focusRdata?: boolean; zoneName: string; busy: boolean; apiError: ApiError | null; notice: string | null; conflict: Conflict<RecordDraft, DnsRecord> | null; onClearApiError: () => void; onClose: () => void; onSave: (record: RecordDraft) => void; onDiscard: () => void; onApply: () => void }) {
  const { t } = useI18n();
  const { errorText } = useErrorText();
  const [draft, setDraft] = useState(initial);
  const initialType = RECORD_TYPES.find(type => type === initial.rtype.toUpperCase());
  // RDATA as typed, per record type: changing the type and back restores what
  // was typed for it. Only the selected type's values are ever encoded and sent.
  const [valuesByType, setValuesByType] = useState<Record<string, Record<string, string>>>(() => ({ [initial.rtype]: initialType ? decodeRecordFields(initialType, initial.rdata) : { rdata: initial.rdata } }));
  const fieldValues = { ...blankFields(draft.rtype), ...valuesByType[draft.rtype] };
  const setFieldValue = (key: string, value: string) => setValuesByType(current => ({ ...current, [draft.rtype]: { ...current[draft.rtype], [key]: value } }));
  const [typeError, setTypeError] = useState('');
  const [localIssue, setLocalIssue] = useState<RecordValidationIssue | null>(null);
  const set = <K extends keyof RecordDraft>(key: K, value: RecordDraft[K]) => setDraft(current => ({ ...current, [key]: value }));
  const inputSpec = RECORD_INPUTS[draft.rtype as RecordType] ?? { placeholder: '\\# <length> <hex-data>', hint: 'rdataHintGeneric' as const, fields: [{ key: 'rdata', label: 'rdata' as const, placeholder: '\\# <length> <hex-data>' }] };
  const fields: readonly RecordInputField[] = inputSpec.fields;
  function submit(event: FormEvent) {
    event.preventDefault();
    if (!isSupportedRecordType(draft.rtype)) { setTypeError(t('unsupportedRecordType')); return; }
    const supportedType = RECORD_TYPES.find(type => type === draft.rtype.toUpperCase());
    const rdata = supportedType ? encodeRecordFields(supportedType, fieldValues) : fieldValues.rdata ?? '';
    const issue = validateRecordInput({ type: draft.rtype, name: draft.name, zone: zoneName, ttl: draft.ttl, fields: fieldValues });
    if (issue) { setLocalIssue(issue); return; }
    setLocalIssue(null);
    onSave({ ...draft, rdata });
  }
  const fieldMessage = (key: string): string => {
    if (localIssue?.field === key) return t(localIssue.message);
    if (apiError?.field === key) return errorText(apiError);
    return '';
  };
  const clearErrors = () => { setLocalIssue(null); onClearApiError(); };
  const typeMessage = typeError || fieldMessage('rtype');
  const show = (key: RecordField, value: RecordDraft[RecordField]) => key === 'active' ? (value ? t('recordActive') : t('recordOff')) : String(value);
  const labels = Object.fromEntries(RECORD_FIELDS) as Record<RecordField, typeof RECORD_FIELDS[number][1]>;
  const conflictRows = (): ConflictRow[] => conflict
    ? recordConflictFields(initial, conflict).map(key => ({ key, label: t(labels[key]), current: conflict.current ? show(key, conflict.current[key]) : t('conflictAbsent'), draft: show(key, conflict.draft[key]) }))
    : [];
  const deleted = Boolean(initial.id) && conflict?.current === null;
  if (conflict) return <Modal title={initial.id ? t('editRecord') : t('newRecord')} busy={busy} onClose={onClose}><ConflictView conflict={conflict} intro={!initial.id ? t('conflictNewRecord') : deleted ? t('conflictRecordDeleted') : t('conflictRecordHint')} rows={conflictRows()} applyLabel={deleted ? t('conflictRecreate') : t('conflictApply')} busy={busy} onDiscard={onDiscard} onApply={onApply} /></Modal>;
  return <Modal title={initial.id ? t('editRecord') : t('newRecord')} busy={busy} problem={localIssue ?? apiError ?? notice ?? (typeError || null)} onClose={onClose}><form onSubmit={submit} className="mt-5 space-y-4">
    <label className="block space-y-1.5 text-sm font-medium">{t('fullName')}<input required value={draft.name} onChange={event => { set('name', event.target.value); clearErrors(); }} aria-invalid={Boolean(fieldMessage('name'))} aria-describedby={`record-name-hint${fieldMessage('name') ? ' record-name-error' : ''}`} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal" /><span id="record-name-hint" className="text-xs font-normal text-ink-subtle">{t('nameMustBelong')}</span>{fieldMessage('name') && <span id="record-name-error" className="block text-xs font-normal text-danger" role="alert">{fieldMessage('name')}</span>}</label>
    <div className="grid gap-4 sm:grid-cols-3">
      <label className="block space-y-1.5 text-sm font-medium">{t('recordType')}<input required list="rdns-record-types" value={draft.rtype} onChange={event => { set('rtype', event.target.value.toUpperCase()); setTypeError(''); clearErrors(); }} placeholder={t('exampleValue', { value: 'A, TYPE65400' })} aria-describedby={`${typeMessage ? 'record-type-error' : 'record-type-hint'}`} aria-invalid={Boolean(typeMessage)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] font-normal" /><datalist id="rdns-record-types">{RECORD_TYPES.map(type => <option key={type} value={type} />)}</datalist><span id="record-type-hint" className="text-xs font-normal text-ink-subtle">{t('supportedTypesHint')}</span>{typeMessage && <span id="record-type-error" className="text-xs font-normal text-danger" role="alert">{typeMessage}</span>}</label>
      {/* The class is fixed (UX-27): managed zones are IN only, so it is stated as text, not offered as a control. */}
      <dl className="space-y-1.5 text-sm font-medium"><dt>{t('recordClass')}</dt><dd data-record-class className="py-2 font-mono text-sm font-normal">{draft.rclass}</dd><dd className="text-xs font-normal text-ink-subtle">{t('recordClassInOnly')}</dd>{fieldMessage('rclass') && <dd><span className="block text-xs font-normal text-danger" role="alert">{fieldMessage('rclass')}</span></dd>}</dl>
      <label className="block space-y-1.5 text-sm font-medium">{t('ttlSeconds')}<input type="number" min="0" max="2147483647" step="1" required value={draft.ttl} onChange={event => { set('ttl', Number(event.target.value)); clearErrors(); }} aria-invalid={Boolean(fieldMessage('ttl'))} aria-describedby={fieldMessage('ttl') ? 'record-ttl-error' : undefined} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] font-normal" />{fieldMessage('ttl') && <span id="record-ttl-error" className="block text-xs font-normal text-danger" role="alert">{fieldMessage('ttl')}</span>}</label>
    </div>
    <fieldset className="space-y-2" aria-describedby={fieldMessage('rdata') ? 'record-rdata-error' : 'record-rdata-hint'}><legend className="text-sm font-medium">{t('rdata')}</legend>{draft.rtype.toUpperCase() === 'TXT' ? <TxtValueField key={initial.id ?? 'new'} label={t(fields[0].label)} value={fieldValues.text ?? ''} invalid={Boolean(fieldMessage('rdata'))} describedBy={`record-rdata-hint${fieldMessage('rdata') ? ' record-rdata-error' : ''}`} onChange={value => { setFieldValue('text', value); clearErrors(); }} /> : <div className={`grid gap-3 ${fields.length > 1 ? 'sm:grid-cols-2' : ''}`}>{fields.map((field, index) => <label key={field.key} className="block space-y-1.5 text-sm font-medium">{t(field.label)}<input id={`record-rdata-${field.key}`} required={field.required !== false} type={field.numeric ? 'number' : 'text'} inputMode={field.numeric ? 'numeric' : undefined} min={field.numeric?.min} max={field.numeric?.max} step={field.numeric ? 1 : undefined} value={fieldValues[field.key] ?? ''} onChange={event => { setFieldValue(field.key, event.target.value); clearErrors(); }} data-autofocus={focusRdata && index === 0 ? true : undefined} placeholder={field.placeholder ? t('exampleValue', { value: field.placeholder }) : undefined} aria-invalid={Boolean(fieldMessage('rdata'))} aria-describedby={index === 0 ? `record-rdata-hint${fieldMessage('rdata') ? ' record-rdata-error' : ''}` : undefined} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal" /></label>)}</div>}<span id="record-rdata-hint" className="block text-xs font-normal text-ink-subtle">{t(inputSpec.hint)}</span>{fieldMessage('rdata') && <span id="record-rdata-error" className="block text-xs font-normal text-danger" role="alert">{fieldMessage('rdata')}</span>}</fieldset>
    <label className="flex items-center gap-2 text-sm"><input type="checkbox" checked={draft.active} onChange={event => { set('active', event.target.checked); clearErrors(); }} />{t('recordIsActive')}</label>
    {notice && <DialogAlert message={notice} />}
    <div className="flex justify-end gap-2 pt-2"><Button disabled={busy} onClick={onClose}>{t('cancel')}</Button><Button variant="primary" type="submit" disabled={busy}>{busy ? t('saving') : t('saveRecord')}</Button></div>
  </form></Modal>;
}
