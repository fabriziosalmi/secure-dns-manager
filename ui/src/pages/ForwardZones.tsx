import { useState, type FormEvent } from 'react';
import { createPortal } from 'react-dom';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { SessionExpiredNotice } from '../components/SessionExpiredNotice';
import { DnsName } from '../components/TableCells';
import { useTableDensity } from '../components/TableDensityProvider';
import { TableSkeleton } from '../components/TableSkeleton';
import { Badge } from '../components/ui/Badge';
import { Button, IconButton } from '../components/ui/Button';
import { ConfirmDialog } from '../components/ui/ConfirmDialog';
import { DialogAlert } from '../components/ui/DialogAlert';
import { PageHeader } from '../components/ui/PageHeader';
import { QueryErrorNotice } from '../components/ui/QueryErrorNotice';
import { Section } from '../components/ui/Section';
import { useModal } from '../hooks/useModal';
import { useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { ApiError, ifMatch, isSessionExpiredError, type ForwardZone, type ForwardZonesDocument, type ForwardZoneTransport } from '../lib/api';
import { api } from '../lib/client';
import { fieldErrors } from '../lib/fieldErrors';
import { useAccess } from '../lib/access';
import { isDemoMode } from '../lib/session';

const FORWARD_ZONES_KEY = ['forward-zones'] as const;
const TRANSPORTS: Record<ForwardZoneTransport, string> = { plain: 'DNS (UDP/TCP)', dot: 'DNS over TLS', doh: 'DNS over HTTPS', doq: 'DNS over QUIC' };
const DEFAULT_PORTS: Record<ForwardZoneTransport, number> = { plain: 53, dot: 853, doh: 443, doq: 853 };
const MAX_FORWARDERS = 16;
const EXAMPLE_DOMAIN = 'corp.example';

interface ForwarderDraft { key: number; address: string; server_name: string; path: string }
interface Draft { name: string; transport: ForwardZoneTransport; forwarders: ForwarderDraft[]; dnssec: boolean }
/** An open dialog: the entry it started from and the revision the page showed then (MGMT-024). */
interface Opened { zone: ForwardZone | null; etag: string }

const zonePath = (name: string) => `/forward-zones/${encodeURIComponent(name.trim().replace(/\.$/, ''))}`;
const isStale = (error: unknown) => error instanceof ApiError && (error.status === 412 || error.status === 428);
const serversText = (zone: ForwardZone) => zone.forwarders.map(server => server.server_name ? `${server.address} (${server.server_name})` : server.address).join(', ');
/** What a save would replace: everything but the time of the last change. */
const contentOf = (zone: ForwardZone | null | undefined) => zone ? JSON.stringify([zone.source, zone.transport, zone.forwarders, zone.dnssec]) : null;

function putBody(draft: Draft) {
  return JSON.stringify({
    transport: draft.transport,
    forwarders: draft.forwarders.map(server => ({
      address: server.address,
      // Only what the transport uses: a name typed before the switch to plain DNS is not sent.
      ...(draft.transport === 'plain' ? {} : { server_name: server.server_name }),
      ...(draft.transport === 'doh' && server.path.trim() !== '' ? { path: server.path } : {}),
    })),
    dnssec: draft.dnssec,
  });
}

export function ForwardZones() {
  const { t } = useI18n();
  const { errorReport } = useErrorText();
  const { density } = useTableDensity();
  const client = useQueryClient();
  const readOnly = !useAccess().canWriteServer || isDemoMode();
  const [editing, setEditing] = useState<Opened | null>(null);
  const [saveError, setSaveError] = useState<Error | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [deleting, setDeleting] = useState<Opened | null>(null);

  const query = useQuery({ queryKey: FORWARD_ZONES_KEY, queryFn: () => api<ForwardZonesDocument>('/forward-zones') });
  const zones = query.data;

  /**
   * After a refused revision: read the collection again and pin the dialog to
   * it. The operator reads what the entry is now before a second attempt.
   */
  async function reload(name: string, opened: Opened): Promise<Opened | null> {
    try {
      const latest = await client.fetchQuery({ queryKey: FORWARD_ZONES_KEY, queryFn: () => api<ForwardZonesDocument>('/forward-zones'), staleTime: 0 });
      const canonical = `${name.trim().replace(/\.$/, '').toLowerCase()}.`;
      const zone = latest.items.find(item => item.name === canonical) ?? null;
      setNotice(contentOf(zone) === contentOf(opened.zone) ? t('forwardZonesChangedElsewhere')
        : zone ? t('forwardZoneConflict', { servers: serversText(zone) }) : t('forwardZoneConflictDeleted'));
      return { zone, etag: latest.etag };
    } catch (error) {
      setNotice(errorReport(error, t('forwardZonesUnavailable')));
      return null;
    }
  }

  const save = useMutation({
    mutationFn: ({ draft, etag }: { draft: Draft; etag: string }) => api<ForwardZonesDocument>(zonePath(draft.name), { method: 'PUT', headers: ifMatch(etag), body: putBody(draft) }),
    onSuccess: updated => { client.setQueryData(FORWARD_ZONES_KEY, updated); closeEditor(); toast.success(t('forwardZoneSaved')); },
    onError: async (error, { draft }) => {
      if (isSessionExpiredError(error)) return;
      if (!isStale(error) || !editing) { setSaveError(error); return; }
      const latest = await reload(draft.name, editing);
      if (latest) setEditing(latest);
    },
  });
  const remove = useMutation({
    mutationFn: ({ zone, etag }: { zone: ForwardZone; etag: string }) => api<ForwardZonesDocument>(`${zonePath(zone.name)}?confirm=${encodeURIComponent(zone.name)}`, { method: 'DELETE', headers: ifMatch(etag) }),
    onSuccess: updated => { client.setQueryData(FORWARD_ZONES_KEY, updated); setDeleting(null); setNotice(null); toast.success(t('forwardZoneDeleted')); },
    onError: async (error, { zone }) => {
      if (isSessionExpiredError(error)) return;
      if (!isStale(error) || !deleting) { setNotice(errorReport(error)); return; }
      const latest = await reload(zone.name, deleting);
      if (!latest) return;
      if (latest.zone?.source === 'database') setDeleting(latest);
      else { setDeleting(null); setNotice(null); toast.error(t('forwardZoneConflictDeleted')); }
    },
  });

  function closeEditor() { setEditing(null); setSaveError(null); setNotice(null); }
  function open(zone: ForwardZone | null) { if (zones) setEditing({ zone, etag: zones.etag }); }
  const writable = !readOnly && Boolean(zones?.resolver_enabled);

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={t('navGroupDns')} title={t('forwardZones')} description={t('forwardZonesDescription')} actions={writable && <Button variant="primary" icon={<Plus />} onClick={() => open(null)}>{t('newForwardZone')}</Button>} />
      <Section title={t('forwardZonesConfigured')} description={t('forwardZonesConfiguredHint')} flush>
        {zones && !zones.resolver_enabled && <p role="status" className="mx-5 mb-4 rounded-control border border-line bg-surface-muted px-3 py-2 text-sm text-ink-secondary">{t('forwardZonesNoResolver')}</p>}
        {zones && zones.applied_revision < zones.revision && zones.resolver_enabled && <p role="status" className="mx-5 mb-4 rounded-control border border-warning-line bg-warning-subtle px-3 py-2 text-sm text-warning">{t('forwardZonesPending')}</p>}
        {query.isPending ? <TableSkeleton label={t('loadingForwardZones')} columns={[{ label: t('forwardZoneName'), className: 'w-[24%]' }, { label: t('forwardServers'), className: 'w-[28%]' }, { label: t('forwardTransport'), className: 'w-[16%]' }, { label: t('forwardValidation'), className: 'w-[10%]' }, { label: t('forwardSource'), className: 'w-[12%]' }, { label: t('actions'), className: 'w-[10%]' }]} />
          : !zones ? <div className="px-5 pb-5"><QueryErrorNotice message={errorReport(query.error, t('forwardZonesUnavailable'))} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={query.isFetching} onRetry={() => { void query.refetch(); }} /></div>
          : <>
            {query.isRefetchError && <div className="px-5 pb-3"><QueryErrorNotice compact message={errorReport(query.error, t('forwardZonesUnavailable'))} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={query.isFetching} onRetry={() => { void query.refetch(); }} /></div>}
            {zones.items.length === 0 ? <div className="mx-5 mb-5 rounded-control border border-dashed border-line p-8 text-center"><p className="text-sm font-medium" role="status">{t('noForwardZones')}</p></div>
              : <div className="data-table overflow-x-auto" data-stack="forward-zones" data-density={density}><table role="table" data-forward-zones-table className="w-full table-fixed text-left text-sm">
                <caption className="sr-only">{t('forwardZonesConfigured')}</caption>
                <thead role="rowgroup" className="text-xs text-ink-muted"><tr role="row">
                  <th scope="col" role="columnheader" className="w-[24%]">{t('forwardZoneName')}</th>
                  <th scope="col" role="columnheader" className="w-[28%]">{t('forwardServers')}</th>
                  <th scope="col" role="columnheader" className="w-[16%]">{t('forwardTransport')}</th>
                  <th scope="col" role="columnheader" className="w-[10%]">{t('forwardValidation')}</th>
                  <th scope="col" role="columnheader" className="w-[12%]">{t('forwardSource')}</th>
                  <th scope="col" role="columnheader" className="w-[10%] text-center"><span className="sr-only">{t('actions')}</span></th>
                </tr></thead>
                <tbody role="rowgroup" className="divide-y divide-line-subtle">{zones.items.map(zone => <tr role="row" key={zone.name} data-forward-zone={zone.name} className="hover:bg-surface-muted/60">
                  <th role="rowheader" scope="row" data-col="name" className="break-words font-mono text-[13px] font-medium"><DnsName name={zone.name} /></th>
                  <td role="cell" data-col="value" className="font-mono text-xs"><ul className="space-y-1">{zone.forwarders.map((server, index) => <li key={index} className="break-words">{server.address}{server.path && <span className="text-ink-muted">{server.path}</span>}{server.server_name && <span className="block text-ink-muted"><DnsName name={server.server_name} /></span>}</li>)}</ul></td>
                  <td role="cell" data-col="type" className="text-xs">{TRANSPORTS[zone.transport]}</td>
                  <td role="cell" data-col="dnssec" className="text-xs"><span aria-hidden="true" className="md:hidden">{t('forwardValidation')}: </span>{zone.dnssec ? t('forwardValidationYes') : t('forwardValidationNo')}</td>
                  <td role="cell" data-col="status"><Badge>{zone.source === 'database' ? t('forwardSource_database') : t('forwardSource_config_file')}</Badge>{zone.overrides_config_file && <span className="mt-1 block text-xs text-ink-muted">{t('forwardOverridesFile')}</span>}</td>
                  <td role="cell" data-col="actions" className="text-center">{!readOnly && <div className="flex items-center justify-center gap-1">
                    {writable && <IconButton size="sm" variant="secondary" icon={<Pencil />} title={`${t('edit')} ${zone.name}`} aria-label={`${t('edit')} ${zone.name}`} onClick={() => open(zone)} />}
                    {zone.source === 'database' && <IconButton size="sm" variant="danger-outline" icon={<Trash2 />} title={`${t('delete')} ${zone.name}`} aria-label={`${t('delete')} ${zone.name}`} onClick={() => setDeleting({ zone, etag: zones.etag })} />}
                  </div>}</td>
                </tr>)}</tbody>
              </table></div>}
          </>}
      </Section>
      {editing && <ForwardZoneDialog initial={editing.zone} busy={save.isPending} error={saveError} notice={notice} onClear={() => setSaveError(null)} onClose={closeEditor} onSave={draft => { setSaveError(null); setNotice(null); save.mutate({ draft, etag: editing.etag }); }} />}
      {deleting?.zone && <ConfirmDialog title={t('confirmDeleteForwardZone')} body={t(deleting.zone.overrides_config_file ? 'deleteForwardZoneOverride' : 'deleteForwardZoneConfirm', { name: deleting.zone.name })} confirmLabel={t('delete')} pendingLabel={t('deleting')} cancelLabel={t('cancel')} destructive busy={remove.isPending} error={notice} onCancel={() => { setDeleting(null); setNotice(null); }} onConfirm={() => { setNotice(null); if (deleting.zone) remove.mutate({ zone: deleting.zone, etag: deleting.etag }); }} />}
    </div>
  );
}

const INPUT = 'h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] font-normal outline-none focus:ring-2 focus:ring-accent';

function ForwardZoneDialog({ initial, busy, error, notice, onClear, onClose, onSave }: { initial: ForwardZone | null; busy: boolean; error: Error | null; notice: string | null; onClear: () => void; onClose: () => void; onSave: (draft: Draft) => void }) {
  const { t } = useI18n();
  const wording = useErrorText();
  const close = () => { if (!busy) onClose(); };
  const modalRef = useModal<HTMLElement>(true, close, error ?? notice);
  // Whether this edits an entry is settled when the dialog opens: a reload
  // after a conflict updates `initial`, and must keep the operator's draft.
  const [editedName] = useState(initial?.name ?? null);
  const [customCa] = useState(Boolean(initial?.forwarders.some(server => server.custom_ca)));
  const [draft, setDraft] = useState<Draft>(() => ({
    name: initial?.name ?? '',
    transport: initial?.transport ?? 'plain',
    forwarders: (initial?.forwarders ?? [{ address: '', server_name: null, path: null }]).map((server, key) => ({ key, address: server.address, server_name: server.server_name ?? '', path: server.path ?? '' })),
    dnssec: initial?.dnssec ?? true,
  }));
  const change = (update: Partial<Draft>) => { setDraft({ ...draft, ...update }); onClear(); };
  const changeServer = (key: number, update: Partial<ForwarderDraft>) => change({ forwarders: draft.forwarders.map(server => server.key === key ? { ...server, ...update } : server) });
  const encrypted = draft.transport !== 'plain';
  const shown = new Set(['name', ...draft.forwarders.flatMap((_, index) => [`forwarders.${index}.address`, ...(encrypted ? [`forwarders.${index}.server_name`] : []), ...(draft.transport === 'doh' ? [`forwarders.${index}.path`] : [])])]);
  const fields = fieldErrors<string>(error, shown, 'forward-zone', wording);
  const alert = notice ?? fields.notice;
  function submit(event: FormEvent) { event.preventDefault(); onSave(draft); }

  return createPortal(<div data-modal-layer className="fixed inset-0 z-[100] flex items-center justify-center bg-backdrop backdrop-blur-[2px] p-4" onMouseDown={event => { if (event.target === event.currentTarget) close(); }}>
    <section ref={modalRef} role="dialog" aria-modal="true" aria-labelledby="forward-zone-title" tabIndex={-1} className="max-h-[92vh] w-full max-w-2xl overflow-y-auto rounded-panel border border-line bg-surface p-5 shadow-overlay sm:p-6">
      <h2 id="forward-zone-title" className="text-base font-semibold">{editedName ? t('editForwardZone') : t('newForwardZone')}</h2>
      <p className="mt-1 text-sm text-ink-muted">{t('forwardZoneFormHint')}</p>
      <SessionExpiredNotice />
      <form onSubmit={submit} className="mt-5 space-y-4">
        <div className="grid gap-4 sm:grid-cols-2">
          <label className="block space-y-1.5 text-sm font-medium">{t('forwardZoneName')}<input required readOnly={editedName !== null} value={draft.name} placeholder={EXAMPLE_DOMAIN} autoCapitalize="none" spellCheck={false} onChange={event => change({ name: event.target.value })} {...fields.inputProps('name')} className={`${INPUT} read-only:text-ink-muted`} />{fields.text('name')}</label>
          <label className="block space-y-1.5 text-sm font-medium">{t('forwardTransport')}<select value={draft.transport} onChange={event => change({ transport: event.target.value as ForwardZoneTransport })} className={INPUT}>{Object.entries(TRANSPORTS).map(([value, label]) => <option key={value} value={value}>{label}</option>)}</select></label>
        </div>
        <fieldset className="space-y-3">
          <legend className="text-sm font-medium">{t('forwardServers')}</legend>
          <p className="text-xs text-ink-muted">{t('forwardServersHint', { port: DEFAULT_PORTS[draft.transport] })}</p>
          {draft.forwarders.map((server, index) => {
            const input = (field: 'address' | 'server_name' | 'path', label: string, placeholder: string, required = true) => {
              const key = `forwarders.${index}.${field}`;
              return <label className="block min-w-0 flex-1 basis-44 space-y-1.5 text-xs font-medium">{label}<input required={required} value={server[field]} placeholder={placeholder} autoCapitalize="none" spellCheck={false} onChange={event => changeServer(server.key, { [field]: event.target.value })} {...fields.inputProps(key)} className={INPUT} />{fields.text(key)}</label>;
            };
            const number = index + 1;
            return <div key={server.key} role="group" aria-label={t('forwardServerNumber', { number })} data-forwarder={index} className="flex flex-wrap items-start gap-3 rounded-control border border-line p-3">
              {input('address', t('forwardAddress'), '10.0.0.10')}
              {encrypted && input('server_name', t('forwardServerName'), 'dns.corp.example')}
              {draft.transport === 'doh' && input('path', t('forwardPath'), '/dns-query', false)}
              {draft.forwarders.length > 1 && <IconButton variant="danger-outline" icon={<Trash2 />} disabled={busy} title={t('removeForwardServer', { number })} aria-label={t('removeForwardServer', { number })} className="mt-5" onClick={() => change({ forwarders: draft.forwarders.filter(other => other.key !== server.key) })} />}
            </div>;
          })}
          {draft.forwarders.length < MAX_FORWARDERS && <Button size="sm" icon={<Plus />} disabled={busy} onClick={() => change({ forwarders: [...draft.forwarders, { key: Math.max(...draft.forwarders.map(server => server.key)) + 1, address: '', server_name: draft.forwarders.at(-1)?.server_name ?? '', path: '' }] })}>{t('addForwardServer')}</Button>}
        </fieldset>
        <div>
          <label className="flex items-center gap-2 text-sm font-medium"><input type="checkbox" checked={draft.dnssec} onChange={event => change({ dnssec: event.target.checked })} aria-describedby="forward-dnssec-hint" className="h-4 w-4 accent-accent" />{t('forwardDnssec')}</label>
          <p id="forward-dnssec-hint" className="mt-1 text-xs text-ink-muted">{t('forwardDnssecHint')}</p>
        </div>
        {customCa && <p className="rounded-control border border-warning-line bg-warning-subtle px-3 py-2 text-sm text-warning">{t('forwardCustomCaLost')}</p>}
        {alert && <DialogAlert message={alert} />}
        <div className="flex justify-end gap-2 pt-2"><Button disabled={busy} onClick={close}>{t('cancel')}</Button><Button variant="primary" type="submit" disabled={busy}>{busy ? t('saving') : t('save')}</Button></div>
      </form>
    </section>
  </div>, document.body);
}
