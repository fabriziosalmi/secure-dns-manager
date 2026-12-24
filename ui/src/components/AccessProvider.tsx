import type { ReactNode } from 'react';
import { keepPreviousData, useQuery } from '@tanstack/react-query';
import { useI18n } from '../i18n/I18nProvider';
import { AccessContext, accessOf, FULL_ACCESS } from '../lib/access';
import { getCurrentSession } from '../lib/api';
import { getToken, isSignInToken } from '../lib/session';
import { useSessionExpired } from '../lib/sessionState';

/** Reads what the caller may do and gives it to the pages (lib/access). */
export function AccessProvider({ demo, children }: { demo: boolean; children: ReactNode }) {
  const { t } = useI18n();
  // Signing in again in an open dialog can change who the caller is.
  const expired = useSessionExpired();
  const token = getToken();
  const session = useQuery({
    queryKey: ['current-session', token],
    queryFn: getCurrentSession,
    enabled: !demo && !expired && token !== '',
    placeholderData: keepPreviousData,
    retry: false,
    staleTime: 300_000,
  });
  // A person may be limited to a few zones: wait, rather than show pages that then go away.
  if (session.isLoading && isSignInToken(token)) return <p className="min-h-screen bg-ground py-12 text-center text-sm text-ink-muted" role="status">{t('loadingApp')}</p>;
  return <AccessContext.Provider value={demo || !session.data ? FULL_ACCESS : accessOf(session.data)}>{children}</AccessContext.Provider>;
}
