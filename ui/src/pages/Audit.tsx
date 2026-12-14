import { type FormEvent, useId, useState } from 'react';
import { useInfiniteQuery } from '@tanstack/react-query';
import { RefreshCw } from 'lucide-react';
import { Badge } from '../components/ui/Badge';
import { Button } from '../components/ui/Button';
import { PageHeader } from '../components/ui/PageHeader';
import { QueryErrorNotice } from '../components/ui/QueryErrorNotice';
import { Section } from '../components/ui/Section';
import { useI18n } from '../i18n/I18nProvider';
import { api, type AuditEvent, type Page } from '../lib/client';
import { isDemoMode } from '../lib/session';

const AUDIT_PAGE_SIZE = 50;

interface AuditFilters {
  zone: string;
  actor: string;
  action: string;
}

function buildAuditPath(filters: AuditFilters, cursor: string | null): string {
  const params = new URLSearchParams();
  params.set('limit', String(AUDIT_PAGE_SIZE));
  if (cursor) params.set('cursor', cursor);
  if (filters.zone.trim()) params.set('zone', filters.zone.trim());
  if (filters.actor.trim()) params.set('actor', filters.actor.trim());
  if (filters.action.trim()) params.set('action', filters.action.trim());
  return `/audit?${params.toString()}`;
}

export function Audit() {
  const { t } = useI18n();
  const tableHeadingId = useId();
  const zoneInputId = useId();
  const actorInputId = useId();
  const actionInputId = useId();

  const [draft, setDraft] = useState<AuditFilters>({ zone: '', actor: '', action: '' });
  const [applied, setApplied] = useState<AuditFilters>({ zone: '', actor: '', action: '' });

  const query = useInfiniteQuery({
    queryKey: ['audit-events', applied],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam }) => api<Page<AuditEvent>>(buildAuditPath(applied, pageParam)),
    getNextPageParam: lastPage => lastPage.next_cursor ?? undefined,
    retry: false,
  });

  const events = query.data?.pages.flatMap(page => page.items) ?? [];
  const hasActiveFilters = Boolean(applied.zone || applied.actor || applied.action);

  const onSubmit = (event: FormEvent) => {
    event.preventDefault();
    setApplied({
      zone: draft.zone.trim(),
      actor: draft.actor.trim(),
      action: draft.action.trim(),
    });
  };

  const clearFilters = () => {
    const empty = { zone: '', actor: '', action: '' };
    setDraft(empty);
    setApplied(empty);
  };

  return <div className="space-y-6">
    <PageHeader
      eyebrow={t('navGroupInsights')}
      title={t('auditLog')}
      description={t('auditDescription')}
      actions={
        <Button
          variant="secondary"
          size="sm"
          icon={<RefreshCw className={query.isFetching ? 'animate-spin' : ''} />}
          disabled={query.isFetching}
          onClick={() => void query.refetch()}
        >
          {query.isFetching ? t('refreshing') : t('refreshStats')}
        </Button>
      }
    />

    {isDemoMode() && (
      <p className="rounded-panel border border-warning-line bg-warning-subtle px-4 py-3 text-[13px] text-warning-ink">
        {t('demoAuditNote')}
      </p>
    )}

    <Section title={t('auditTableTitle')}>
      <form onSubmit={onSubmit} className="mb-4 grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
        <div className="flex flex-col gap-1">
          <label htmlFor={zoneInputId} className="text-xs font-medium text-ink-muted">{t('auditFilterZone')}</label>
          <input
            id={zoneInputId}
            name="zone"
            type="text"
            value={draft.zone}
            onChange={e => setDraft(prev => ({ ...prev, zone: e.target.value }))}
            placeholder={t('auditZonePlaceholder')}
            className="h-9 rounded-control border border-line bg-surface px-2.5 text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={actorInputId} className="text-xs font-medium text-ink-muted">{t('auditFilterActor')}</label>
          <input
            id={actorInputId}
            name="actor"
            type="text"
            value={draft.actor}
            onChange={e => setDraft(prev => ({ ...prev, actor: e.target.value }))}
            placeholder={t('auditActorPlaceholder')}
            className="h-9 rounded-control border border-line bg-surface px-2.5 text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent"
          />
        </div>
        <div className="flex flex-col gap-1">
          <label htmlFor={actionInputId} className="text-xs font-medium text-ink-muted">{t('auditFilterAction')}</label>
          <input
            id={actionInputId}
            name="action"
            type="text"
            value={draft.action}
            onChange={e => setDraft(prev => ({ ...prev, action: e.target.value }))}
            placeholder={t('auditActionPlaceholder')}
            className="h-9 rounded-control border border-line bg-surface px-2.5 text-sm text-ink focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent"
          />
        </div>
        <div className="flex items-end gap-2">
          <Button type="submit" variant="primary" size="sm">{t('auditApplyFilters')}</Button>
          {(hasActiveFilters || draft.zone || draft.actor || draft.action) && (
            <Button type="button" variant="secondary" size="sm" onClick={clearFilters}>
              {t('auditClearFilters')}
            </Button>
          )}
        </div>
      </form>

      <p id={tableHeadingId} role="status" aria-live="polite" className="mb-3 text-xs text-ink-muted">
        {query.isPending ? t('loadingAudit') : t('auditCount', { count: events.length })}
      </p>

      {query.isError && (
        <div className="mb-4">
          <QueryErrorNotice
            message={t('auditUnavailable', { message: query.error instanceof Error ? query.error.message : String(query.error) })}
            retryLabel={t('retryRequest')}
            retryingLabel={t('retryingRequest')}
            busy={query.isFetching}
            onRetry={() => void query.refetch()}
            compact
          />
        </div>
      )}

      {!query.isPending && !query.isError && events.length === 0 && (
        <p data-audit-empty className="py-6 text-center text-sm text-ink-muted">{t('auditEmpty')}</p>
      )}

      {events.length > 0 && (
        <div
          role="region"
          aria-labelledby={tableHeadingId}
          tabIndex={0}
          className="overflow-x-auto rounded-control border border-line-subtle focus-visible:outline-hidden focus-visible:ring-2 focus-visible:ring-accent"
        >
          <table className="w-full border-collapse text-left text-sm">
            <thead className="sticky top-0 bg-surface-muted text-xs font-semibold uppercase tracking-wide text-ink-muted">
              <tr>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColTime')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColAction')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColOutcome')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColActor')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColZone')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColResource')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColRevision')}</th>
                <th scope="col" className="whitespace-nowrap px-3 py-2.5">{t('auditColRequestId')}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line-subtle bg-surface">
              {events.map(ev => (
                <tr key={ev.id} data-audit-row={ev.id}>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink-secondary">
                    <time dateTime={ev.occurred_at}>{ev.occurred_at}</time>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <Badge tone="neutral">{ev.action}</Badge>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5">
                    <Badge tone={ev.outcome === 'denied' ? 'danger' : 'success'}>
                      {ev.outcome === 'denied' ? t('auditOutcomeDenied') : t('auditOutcomeCommitted')}
                    </Badge>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink">
                    {ev.actor} <span className="text-ink-muted">({ev.actor_role})</span>
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink">{ev.zone_name}</td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink-secondary">
                    {ev.resource_type}: {ev.resource_name}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs tabular-nums text-ink-secondary">
                    {ev.zone_revision ?? '—'}
                  </td>
                  <td className="whitespace-nowrap px-3 py-2.5 font-mono text-xs text-ink-muted">{ev.request_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {query.hasNextPage && (
        <div className="mt-4 flex justify-center">
          <Button
            variant="secondary"
            size="sm"
            disabled={query.isFetchingNextPage}
            onClick={() => void query.fetchNextPage()}
          >
            {query.isFetchingNextPage ? t('refreshing') : t('auditLoadMore')}
          </Button>
        </div>
      )}
    </Section>
  </div>;
}
