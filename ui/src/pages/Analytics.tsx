import { useState } from 'react';
import { useQuery } from '@tanstack/react-query';
import { Activity, RefreshCw } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { api, type RuntimeStats } from '../lib/client';
import { ApiError } from '../lib/errors';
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

export function Analytics() {
  const { locale, t } = useI18n();
  const { errorReport } = useErrorText();
  const [bootState, setBootState] = useState<{ firstBootId: string | null; reset: boolean }>({
    firstBootId: null,
    reset: false,
  });
  const query = useQuery({
    queryKey: ['runtime-stats'],
    queryFn: async () => {
      const data = await api<RuntimeStats>('/runtime/stats');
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
  const number = new Intl.NumberFormat(locale);
  const snapshot = query.data;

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
  </div>;
}
