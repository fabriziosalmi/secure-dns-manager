import type { ReactNode } from 'react';
import { CircleCheck, CircleDashed, CircleHelp, CircleX, RefreshCw, TriangleAlert } from 'lucide-react';
import { CapabilitiesTable } from '../components/CapabilitiesTable';
import { Badge, type BadgeTone } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { QueryErrorNotice } from '../components/ui/QueryErrorNotice';
import { Section } from '../components/ui/Section';
import { useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { resolutionModeText, serverModeText } from '../lib/capabilityText';
import { isDemoMode } from '../lib/session';
import { CAPABILITIES_REFETCH_INTERVAL_MS, HEALTH_REFETCH_INTERVAL_MS, useCapabilities, useHealth } from '../lib/serverStatus';

type ItemState = 'ready' | 'unavailable' | 'unknown' | 'not-reported';

const STATE_TONE: Record<ItemState, BadgeTone> = { ready: 'success', unavailable: 'danger', unknown: 'neutral', 'not-reported': 'neutral' };
const STATE_ICON: Record<ItemState, ReactNode> = {
  ready: <CircleCheck className="h-5 w-5 text-success" aria-hidden="true" />,
  unavailable: <CircleX className="h-5 w-5 text-danger" aria-hidden="true" />,
  unknown: <CircleHelp className="h-5 w-5 text-ink-muted" aria-hidden="true" />,
  'not-reported': <CircleDashed className="h-5 w-5 text-ink-muted" aria-hidden="true" />,
};

/** "ok" is the only value src/api/health.rs uses for a ready component; anything else is shown as not ready, with the raw value. */
function componentState(value: string | undefined): ItemState {
  if (value === undefined) return 'unknown';
  return value === 'ok' ? 'ready' : 'unavailable';
}

function ReadinessItem({ id, label, state, serverValue, hint }: { id: string; label: string; state: ItemState; serverValue?: string; hint?: string }) {
  const { t } = useI18n();
  const stateText = { ready: t('stateReady'), unavailable: t('stateUnavailable'), unknown: t('stateUnknown'), 'not-reported': t('stateNotReported') }[state];
  return <div data-status-item={id} data-state={state} className="min-w-0 rounded-panel border border-line-subtle bg-surface-muted p-4">
    <dt className="flex items-center gap-2 text-sm font-medium text-ink"><span className="shrink-0">{STATE_ICON[state]}</span>{label}</dt>
    <dd className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1">
      <Badge tone={STATE_TONE[state]} data-status-text>{stateText}</Badge>
      {serverValue !== undefined && <span className="text-xs text-ink-muted">{t('serverValue')} <code data-server-value className="font-mono text-ink-secondary">{serverValue}</code></span>}
    </dd>
    {hint && <dd className="mt-2 text-xs text-ink-muted">{hint}</dd>}
  </div>;
}

function Fact({ id, label, value }: { id: string; label: string; value: string | number }) {
  return <div data-capability={id} className="min-w-0">
    <dt className="text-xs font-medium text-ink-muted">{label}</dt>
    <dd className="mt-1 break-words font-mono text-sm text-ink">{value}</dd>
  </div>;
}

export function Status() {
  const { locale, t } = useI18n();
  const { errorReport } = useErrorText();
  const health = useHealth();
  const capabilities = useCapabilities({ poll: true });
  const reading = health.data;
  const busy = health.isFetching || capabilities.isFetching;
  const refresh = () => { void health.refetch(); void capabilities.refetch(); };
  const lastRead = health.dataUpdatedAt > 0 ? new Date(health.dataUpdatedAt) : null;
  const warnings = reading?.health.warnings ?? [];

  return <div className="space-y-6">
    <PageHeader
      eyebrow={t('navGroupInsights')}
      title={t('serverStatus')}
      description={t('serverStatusDescription')}
      actions={<>
        <p className="text-xs text-ink-muted">{lastRead
          ? <time dateTime={lastRead.toISOString()}>{t('lastRead', { time: lastRead.toLocaleTimeString(locale) })}</time>
          : t('notReadYet')}</p>
        <Button variant="secondary" size="sm" icon={<RefreshCw className={busy ? 'animate-spin' : ''} />} disabled={busy} onClick={refresh}>{busy ? t('refreshing') : t('refreshStats')}</Button>
      </>}
    />
    <p className="text-xs text-ink-muted">{t('autoRefreshHint', { seconds: HEALTH_REFETCH_INTERVAL_MS / 1000, minutes: CAPABILITIES_REFETCH_INTERVAL_MS / 60_000 })}</p>
    {isDemoMode() && <p className="rounded-panel border border-warning-line bg-warning-subtle px-4 py-3 text-[13px] text-warning-ink">{t('demoStatusNote')}</p>}

    <Section title={t('readiness')} description={t('readinessHint')}>
      {health.isPending && <p role="status" className="mb-4 text-sm text-ink-muted">{t('loadingStatus')}</p>}
      {health.isError && <div className="mb-4"><QueryErrorNotice
        message={t('healthUnreadable', { message: errorReport(health.error) })}
        retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={health.isFetching} onRetry={() => void health.refetch()} compact /></div>}
      {/* A degraded reading can arrive with any refresh: a polite live region that stays mounted announces it (WCAG 4.1.3), as the shell's warning banner does; it is a reading, not an error, so never role=alert. */}
      <div aria-live="polite">
        {reading && reading.httpStatus !== 200 && <p data-health-degraded className="mb-4 flex items-start gap-2 rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{t('healthDegraded', { status: reading.httpStatus, value: reading.health.status })}</span>
        </p>}
        {reading?.health.rpz?.status === 'degraded' && <p data-rpz-degraded className="mb-4 flex items-start gap-2 rounded-control border border-warning-line bg-warning-subtle px-3 py-2 text-sm text-warning-ink">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" />
          <span>{t('rpzReloadDegraded', { error: reading.health.rpz.last_reload_error ?? 'unknown error' })}</span>
        </p>}
      </div>
      <dl className="grid gap-3 md:grid-cols-3">
        <ReadinessItem id="process" label={t('processReadiness')} state={componentState(reading?.health.process)} serverValue={reading?.health.process} hint={reading ? undefined : t('healthUnknownHint')} />
        <ReadinessItem id="database" label={t('databaseReadiness')} state={componentState(reading?.health.database)} serverValue={reading?.health.database} hint={reading ? undefined : t('healthUnknownHint')} />
        <ReadinessItem
          id="listeners"
          label={t('listenerReadiness')}
          state={reading ? (reading.health.listeners !== undefined ? componentState(reading.health.listeners) : 'not-reported') : 'unknown'}
          serverValue={reading?.health.listeners}
          hint={reading ? (reading.health.listeners !== undefined ? undefined : t('listenerNotReported')) : t('healthUnknownHint')}
        />
      </dl>
    </Section>

    <Section title={t('healthWarnings')} description={t('healthWarningsHint')}>
      {warnings.length > 0
        ? <ul data-status-warnings className="space-y-2">{warnings.map((warning, index) => <li key={`${index}:${warning}`} className="flex items-start gap-2 rounded-control border border-warning-line bg-warning-subtle px-3 py-2 text-sm text-warning-ink">
          <TriangleAlert className="mt-0.5 h-4 w-4 shrink-0" aria-hidden="true" /><span className="min-w-0 break-words">{warning}</span>
        </li>)}</ul>
        : <p className="text-sm text-ink-muted">{reading ? t('noHealthWarnings') : t('healthUnknownHint')}</p>}
    </Section>

    <Section title={t('serverCapabilities')} description={t('capabilitiesDescription')}>
      {capabilities.isPending && <p role="status" className="text-sm text-ink-muted">{t('loadingCapabilities')}</p>}
      {capabilities.isError && <QueryErrorNotice
        message={`${t('capabilitiesUnavailable')} ${errorReport(capabilities.error, '')}`.trim()}
        retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={capabilities.isFetching} onRetry={() => void capabilities.refetch()} compact />}
      {capabilities.data && <>
        <dl className="mb-5 grid gap-4 sm:grid-cols-2 lg:grid-cols-5">
          <Fact id="server_version" label={t('serverVersion')} value={capabilities.data.server_version} />
          <Fact id="api_schema_version" label={t('apiSchemaVersion')} value={capabilities.data.api_schema_version} />
          <Fact id="mode" label={t('serverMode')} value={serverModeText(t, capabilities.data.mode)} />
          {capabilities.data.resolution_mode && (
            <Fact id="resolution_mode" label={t('resolutionMode')} value={resolutionModeText(t, capabilities.data.resolution_mode)} />
          )}
          <Fact id="schema_version" label={t('capabilitySchemaVersion')} value={capabilities.data.schema_version} />
        </dl>
        <CapabilitiesTable capabilities={capabilities.data} />
      </>}
    </Section>
  </div>;
}
