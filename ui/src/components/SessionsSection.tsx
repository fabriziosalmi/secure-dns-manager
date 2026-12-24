import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { LogOut } from 'lucide-react';
import toast from 'react-hot-toast';
import { useErrorText } from '../i18n/apiErrors';
import { useI18n } from '../i18n/I18nProvider';
import { useAccess } from '../lib/access';
import { listSessions, revokeSession, type SignInSession } from '../lib/api';
import { personName } from '../lib/session';
import { Badge } from './ui/Badge';
import { Button } from './ui/Button';
import { ConfirmDialog } from './ui/ConfirmDialog';
import { QueryErrorNotice } from './ui/QueryErrorNotice';
import { Section } from './ui/Section';

/** The people signed in through the identity provider, each with a way to end the session (SEC-015). */
export function SessionsSection() {
  const { locale, t } = useI18n();
  const { errorReport } = useErrorText();
  const { canWriteServer } = useAccess();
  const client = useQueryClient();
  const [ending, setEnding] = useState<SignInSession | null>(null);
  const [error, setError] = useState<string | null>(null);
  const query = useQuery({ queryKey: ['sign-in-sessions'], queryFn: listSessions });
  const revoke = useMutation({
    mutationFn: (session: SignInSession) => revokeSession(session.id),
    onSuccess: (_, session) => {
      setEnding(null);
      toast.success(t('sessionEnded', { name: personName(session.principal) }));
      void client.invalidateQueries({ queryKey: ['sign-in-sessions'] });
    },
    onError: failure => setError(errorReport(failure, t('sessionEndFailed'))),
  });
  const time = (seconds: number) => new Date(seconds * 1000).toLocaleString(locale);
  const roles = (session: SignInSession) => [
    ...(session.role ? [t('sessionRoleServer', { role: t(session.role === 'admin' ? 'roleAdmin' : 'roleReadonly') })] : []),
    ...session.zones.map(entry => `${entry.zone}: ${t(entry.role === 'admin' ? 'roleAdmin' : 'roleReadonly')}`),
  ].join(' · ');
  const items = Array.isArray(query.data?.items) ? query.data.items : null;

  return <Section title={t('sessionsTitle')} description={t('sessionsHint')}>
    {query.isPending ? <p role="status" className="text-sm text-ink-muted">{t('sessionsLoading')}</p>
      : !items ? <QueryErrorNotice message={errorReport(query.error, t('sessionsUnavailable'))} retryLabel={t('retryRequest')} retryingLabel={t('retryingRequest')} busy={query.isFetching} onRetry={() => { void query.refetch(); }} />
      : items.length === 0 ? <p role="status" className="text-sm text-ink-muted">{t('sessionsNone')}</p>
      : <ul data-sessions className="divide-y divide-line-subtle">{items.map(session => <li key={session.id} className="flex flex-wrap items-center justify-between gap-3 py-3 first:pt-0 last:pb-0">
        <div className="min-w-0 flex-1">
          <p className="flex flex-wrap items-center gap-2 text-sm font-medium"><span className="break-all">{personName(session.principal)}</span>{session.current && <Badge>{t('sessionCurrent')}</Badge>}</p>
          <p className="break-words text-xs text-ink-secondary">{roles(session)}</p>
          <p className="text-xs text-ink-muted">{t('sessionTimes', { created: time(session.created_at_unix), expires: time(session.expires_at_unix) })}</p>
        </div>
        {canWriteServer && <Button size="sm" variant="danger-outline" icon={<LogOut />} aria-label={`${t('sessionEnd')}: ${personName(session.principal)}, ${time(session.created_at_unix)}`} onClick={() => { setError(null); setEnding(session); }}>{t('sessionEnd')}</Button>}
      </li>)}</ul>}
    {query.data?.truncated && <p className="mt-3 text-xs text-ink-muted">{t('sessionsTruncated')}</p>}
    {ending && <ConfirmDialog title={t('sessionEndTitle')} body={t('sessionEndConfirm', { name: personName(ending.principal) })} confirmLabel={t('sessionEnd')} pendingLabel={t('sessionEnding')} cancelLabel={t('cancel')} destructive busy={revoke.isPending} error={error} onCancel={() => setEnding(null)} onConfirm={() => { setError(null); revoke.mutate(ending); }} />}
  </Section>;
}
