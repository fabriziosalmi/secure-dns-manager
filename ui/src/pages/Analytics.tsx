import { useState, type FormEvent } from 'react';
import { useMutation, useQuery } from '@tanstack/react-query';
import { Activity, RefreshCw, Search, Trash2 } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import {
  api,
  type CacheFlushResponse,
  type DiagnosticsQueryResponse,
  type DiagnosticsRecord,
  type GlobalStats,
} from '../lib/client';
import { ApiError } from '../lib/errors';
import { useAccess } from '../lib/access';
import { isDemoMode } from '../lib/session';

/** A counter the server reported, drawn as rustcd's compact stat card (stat-card-compact, stat-label, stat-val). */
function Metric({ label, value, detail }: { label: string; value: string; detail?: string }) {
  return <div className="flex min-w-0 flex-col gap-2 rounded-panel border border-line bg-surface p-3.5">
    <p className="text-[13px] font-medium text-ink-muted">{label}</p>
    <p className="break-words text-[1.875rem] font-semibold leading-9 tabular-nums text-ink">{value}</p>
    {detail && <p className="text-[13px] text-ink-muted">{detail}</p>}
  </div>;
}

function bytes(value: number, locale: string) {
  if (value < 1024) return `${value} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let amount = value;
  let unit = -1;
  do { amount /= 1024; unit += 1; } while (amount >= 1024 && unit < units.length - 1);
  return `${new Intl.NumberFormat(locale, { maximumFractionDigits: 1 }).format(amount)} ${units[unit]}`;
}

const DIAG_RECORD_TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'SOA', 'SRV', 'PTR', 'CAA', 'HTTPS', 'SVCB', 'DS', 'DNSKEY'];

function DiagnosticsSection({ title, records, emptyLabel }: { title: string; records: DiagnosticsRecord[]; emptyLabel: string }) {
  return <div className="space-y-2">
    <h4 className="text-xs font-semibold uppercase tracking-wide text-ink-muted">{title}</h4>
    {records.length === 0
      ? <p className="text-xs text-ink-muted">{emptyLabel}</p>
      : <ul className="space-y-1.5 font-mono text-xs text-ink">
        {records.map((rr, idx) => (
          <li key={`${rr.name}:${rr.rtype}:${rr.rdata}:${idx}`} className="rounded-control border border-line-subtle bg-surface-muted px-3 py-2 break-all">
            {rr.name} {rr.ttl} {rr.rclass} {rr.rtype} {rr.rdata}
          </li>
        ))}
      </ul>}
  </div>;
}

export function Analytics() {
  const { locale, t } = useI18n();
  const { errorReport } = useErrorText();
  const [bootState, setBootState] = useState<{ firstBootId: string | null; reset: boolean }>({
    firstBootId: null,
    reset: false,
  });
  const [flushName, setFlushName] = useState('');
  const [diagName, setDiagName] = useState('');
  const [diagType, setDiagType] = useState('A');
  const [diagDnssec, setDiagDnssec] = useState(false);

  const query = useQuery({
    queryKey: ['runtime-stats'],
    queryFn: async () => {
      const data = await api<GlobalStats>('/stats');
      if (data.boot_id) {
        const currentBootId = data.boot_id;
        setBootState(prev => ({
          firstBootId: prev.firstBootId ?? currentBootId,
          reset: prev.reset || (prev.firstBootId !== null && prev.firstBootId !== currentBootId),
        }));
      }
      return data;
    },
    staleTime: 10_000,
    refetchInterval: 15_000,
    refetchOnWindowFocus: true,
    retry: false,
  });
  const flushMutation = useMutation({
    mutationFn: (name: string) => {
      const trimmed = name.trim();
      return api<CacheFlushResponse>('/cache/flush', {
        method: 'POST',
        body: JSON.stringify(trimmed ? { name: trimmed } : {}),
      });
    },
    onSuccess: () => {
      void query.refetch();
    },
  });
  const diagMutation = useMutation({
    mutationFn: (params: { name: string; rtype: string; dnssec_ok: boolean }) => (
      api<DiagnosticsQueryResponse>('/diagnostics/query', {
        method: 'POST',
        body: JSON.stringify(params),
      })
    ),
  });

  const handleFlush = (event: FormEvent) => {
    event.preventDefault();
    flushMutation.mutate(flushName);
  };
  const handleDiag = (event: FormEvent) => {
    event.preventDefault();
    const trimmed = diagName.trim();
    if (!trimmed) return;
    diagMutation.mutate({ name: trimmed, rtype: diagType, dnssec_ok: diagDnssec });
  };
  const number = new Intl.NumberFormat(locale);
  const snapshot = query.data;
  const demo = isDemoMode();
  // A diagnostic query changes nothing, so a read-only role may send one.
  const readOnly = !useAccess().canWriteServer || demo;

  return <div className="space-y-6">
    <PageHeader
      eyebrow={t('navGroupInsights')}
      title={t('analytics')}
      description={t('analyticsDescription')}
      actions={<Button variant="secondary" size="sm" icon={<RefreshCw className={query.isFetching ? 'animate-spin' : ''} />} disabled={query.isFetching} onClick={() => void query.refetch()}>{query.isFetching ? t('refreshing') : t('refreshStats')}</Button>}
    />
    {isDemoMode() && <p className="rounded-panel border border-warning-line bg-warning-subtle px-4 py-3 text-[13px] text-warning-ink">{t('demoAnalyticsNote')}</p>}
    {query.isPending && <p role="status" className="py-8 text-center text-sm text-ink-muted">{t('loadingAnalytics')}</p>}
    {query.isError && <div className="rounded-panel border border-danger-line bg-danger-subtle p-4 text-sm text-danger">
      <p role="alert">{query.error instanceof ApiError && query.error.status === 404
        ? t('runtimeStatsEndpointMissing')
        : <>{t('analyticsUnavailable')} {errorReport(query.error, '')}</>}</p>
      <Button className="mt-3" variant="secondary" size="sm" onClick={() => void query.refetch()}>{t('refreshStats')}</Button>
    </div>}
    {snapshot && <>
      <Section title={t('runtimeSnapshot')} description={t('runtimeSnapshotHint')}>
        {bootState.reset && (
          <p role="status" data-runtime-reset-notice className="mb-3 rounded-panel border border-warning-line bg-warning-subtle px-3 py-2 text-xs text-warning-ink">
            {t('runtimeResetNotice')}
          </p>
        )}
        <div className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs text-ink-muted">
          <span className="inline-flex items-center gap-1.5"><Activity className="h-4 w-4" aria-hidden="true" />{t('sampledAt')}: {new Date(snapshot.sampled_at_unix_ms).toLocaleTimeString(locale)}</span>
          {snapshot.started_at_unix_ms !== undefined && (
            <span data-runtime-started-at>{t('runtimeStartedAt')}: {new Date(snapshot.started_at_unix_ms).toLocaleString(locale)}</span>
          )}
          {snapshot.boot_id && (
            <span data-runtime-boot-id className="font-mono">{t('runtimeBootId')}: {snapshot.boot_id}</span>
          )}
          <span>{t('runtimeSchemaVersion', { version: snapshot.schema_version })}</span>
        </div>
      </Section>
      {(snapshot.zones || snapshot.queries) && (
        <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4" data-global-stats-summary>
          {snapshot.zones && <>
            <Metric label={t('dnsZones')} value={`${number.format(snapshot.zones.active_zones)} / ${number.format(snapshot.zones.total_zones)}`} />
            <Metric label={t('statsRecords')} value={`${number.format(snapshot.zones.active_records)} / ${number.format(snapshot.zones.total_records)}`} />
          </>}
          {snapshot.queries && <>
            <Metric label={t('statsQueries')} value={number.format(snapshot.queries.total)} />
            <Metric label={t('statsAuthoritative')} value={number.format(snapshot.queries.by_path.authoritative ?? 0)} />
          </>}
        </div>
      )}
      <div className="grid gap-4 xl:grid-cols-2">
        <Section title={t('cache')}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Metric label={t('cacheEntries')} value={`${number.format(snapshot.cache.entries)} / ${number.format(snapshot.cache.max_entries)}`} />
            <Metric label={t('cacheBytes')} value={`${bytes(snapshot.cache.estimated_bytes, locale)} / ${bytes(snapshot.cache.max_estimated_bytes, locale)}`} />
            <Metric label={t('cacheHits')} value={number.format(snapshot.cache.hits)} />
            <Metric label={t('cacheMisses')} value={number.format(snapshot.cache.misses)} />
            <Metric label={t('cacheInsertions')} value={number.format(snapshot.cache.insertions)} />
            <Metric label={t('cacheEvictions')} value={number.format(snapshot.cache.evictions)} />
            <Metric label={t('cacheRejected')} value={number.format(snapshot.cache.rejected_admissions)} />
          </div>
        </Section>
        <Section title={t('udpListener')}>
          <div className="grid gap-3 sm:grid-cols-2">
            <Metric label={t('udpInflightLimit')} value={number.format(snapshot.udp.inflight_limit)} />
            <Metric label={t('udpInflightRejected')} value={number.format(snapshot.udp.inflight_rejections)} />
            <Metric label={t('udpTimeouts')} value={number.format(snapshot.udp.resolution_timeouts)} />
          </div>
        </Section>
      </div>
    </>}

    <div className="grid gap-4 xl:grid-cols-2">
      <Section title={t('cacheFlushTitle')} description={t('cacheFlushHint')}>
        <form onSubmit={handleFlush} className="space-y-3" data-cache-flush-form>
          <div>
            <label htmlFor="cache-flush-name" className="block text-xs font-medium text-ink-muted">{t('cacheFlushNameLabel')}</label>
            <input
              id="cache-flush-name"
              type="text"
              value={flushName}
              onChange={event => setFlushName(event.target.value)}
              placeholder={t('cacheFlushNamePlaceholder')}
              disabled={readOnly || flushMutation.isPending}
              className="mt-1 w-full rounded-control border border-line bg-surface px-3 py-2 font-mono text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
            />
          </div>
          <Button
            type="submit"
            variant="secondary"
            size="sm"
            icon={<Trash2 className="h-4 w-4" aria-hidden="true" />}
            disabled={readOnly || flushMutation.isPending}
          >
            {flushMutation.isPending ? t('cacheFlushing') : t('cacheFlushButton')}
          </Button>
          {flushMutation.isError && (
            <p role="alert" className="rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-xs text-danger">
              {errorReport(flushMutation.error)}
            </p>
          )}
          {flushMutation.isSuccess && (
            <p role="status" data-cache-flush-result className="rounded-control border border-line-subtle bg-surface-muted px-3 py-2 text-xs text-ink">
              {t('cacheFlushedResult', {
                scope: flushMutation.data.name ?? flushMutation.data.scope,
                flushed: flushMutation.data.flushed_entries,
                before: flushMutation.data.entries_before,
                after: flushMutation.data.entries_after,
              })}
            </p>
          )}
        </form>
      </Section>

      <Section title={t('diagTitle')} description={t('diagHint')}>
        <form onSubmit={handleDiag} className="space-y-3" data-diag-query-form>
          <div className="grid gap-3 sm:grid-cols-3">
            <div className="sm:col-span-2">
              <label htmlFor="diag-query-name" className="block text-xs font-medium text-ink-muted">{t('diagNameLabel')}</label>
              <input
                id="diag-query-name"
                type="text"
                required
                value={diagName}
                onChange={event => setDiagName(event.target.value)}
                placeholder={t('diagNamePlaceholder')}
                disabled={demo || diagMutation.isPending}
                className="mt-1 w-full rounded-control border border-line bg-surface px-3 py-2 font-mono text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
              />
            </div>
            <div>
              <label htmlFor="diag-query-type" className="block text-xs font-medium text-ink-muted">{t('diagTypeLabel')}</label>
              <select
                id="diag-query-type"
                value={diagType}
                onChange={event => setDiagType(event.target.value)}
                disabled={demo || diagMutation.isPending}
                className="mt-1 w-full rounded-control border border-line bg-surface px-3 py-2 font-mono text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent focus-visible:ring-offset-2 focus-visible:ring-offset-surface"
              >
                {DIAG_RECORD_TYPES.map(rtype => <option key={rtype} value={rtype}>{rtype}</option>)}
              </select>
            </div>
          </div>
          <label className="flex items-center gap-2 text-xs text-ink-secondary">
            <input
              type="checkbox"
              checked={diagDnssec}
              onChange={event => setDiagDnssec(event.target.checked)}
              disabled={demo || diagMutation.isPending}
            />
            {t('diagDnssecLabel')}
          </label>
          <Button
            type="submit"
            variant="secondary"
            size="sm"
            icon={<Search className="h-4 w-4" aria-hidden="true" />}
            disabled={demo || diagMutation.isPending || !diagName.trim()}
          >
            {diagMutation.isPending ? t('diagRunning') : t('diagRunButton')}
          </Button>
          {diagMutation.isError && (
            <p role="alert" className="rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-xs text-danger">
              {errorReport(diagMutation.error)}
            </p>
          )}
          {diagMutation.isSuccess && (
            <div data-diag-result className="space-y-3 rounded-panel border border-line-subtle bg-surface p-3">
              <div className="flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-ink">
                <span>{t('diagRcode')}: <strong>{diagMutation.data.rcode}</strong></span>
                <span>{t('diagDuration')}: {t('diagDurationValue', { ms: diagMutation.data.duration_ms })}</span>
                <span>
                  {t('diagFlags')}: {[
                    diagMutation.data.authoritative ? 'AA' : null,
                    diagMutation.data.authenticated_data ? 'AD' : null,
                    diagMutation.data.recursion_available ? 'RA' : null,
                    diagMutation.data.truncated ? 'TC' : null,
                  ].filter(Boolean).join(' ') || '-'}
                </span>
              </div>
              <DiagnosticsSection title={t('diagAnswers', { count: diagMutation.data.answers.length })} records={diagMutation.data.answers} emptyLabel={t('diagNoRecords')} />
              {diagMutation.data.authority.length > 0 && (
                <DiagnosticsSection title={t('diagAuthority', { count: diagMutation.data.authority.length })} records={diagMutation.data.authority} emptyLabel={t('diagNoRecords')} />
              )}
              {diagMutation.data.additional.length > 0 && (
                <DiagnosticsSection title={t('diagAdditional', { count: diagMutation.data.additional.length })} records={diagMutation.data.additional} emptyLabel={t('diagNoRecords')} />
              )}
            </div>
          )}
        </form>
      </Section>
    </div>
  </div>;
}
