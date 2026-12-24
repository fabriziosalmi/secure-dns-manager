import { useEffect, useId, useRef, useState, type KeyboardEvent } from 'react';
import { KeyRound, LogIn } from 'lucide-react';
import { Button } from './ui/Button';
import { ApiError, setToken, verifyToken } from '../lib/api';
import { clearSessionExpired, holdDraft, useSessionExpired } from '../lib/sessionState';
import { signInWithPopup } from '../lib/sso';
import { useSsoName } from '../lib/useSsoName';
import { useErrorText } from '../i18n/apiErrors';
import { useI18n } from '../i18n/I18nProvider';

/**
 * Part of every dialog that holds a draft. While the dialog is open the app
 * does not leave for the sign-in screen when the server rejects the token
 * (lib/sessionState); this notice then says that the session expired and that
 * the change was not saved, and lets the operator sign in again in place. It
 * never resends anything: the draft stays in the form, and the operator
 * submits it again (MGMT-024).
 */
export function SessionExpiredNotice() {
  const { t } = useI18n();
  const expired = useSessionExpired();
  const [token, setValue] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const [renewed, setRenewed] = useState(false);
  const input = useRef<HTMLInputElement>(null);
  const id = useId();
  const { errorReport } = useErrorText();
  const ssoName = useSsoName(expired);
  const [ssoError, setSsoError] = useState('');
  // The sign-in in the second window; starting another one, or closing the dialog, gives it up.
  const popup = useRef<AbortController | null>(null);
  useEffect(() => () => popup.current?.abort(), []);

  async function sso() {
    popup.current?.abort();
    const attempt = new AbortController();
    popup.current = attempt;
    setSsoError('');
    try {
      await signInWithPopup(attempt.signal);
      setRenewed(true);
      clearSessionExpired();
    } catch (failure) {
      if (!attempt.signal.aborted) setSsoError(errorReport(failure, t('ssoFailed')));
    }
  }

  useEffect(() => holdDraft(), []);
  useEffect(() => {
    if (!expired) return;
    input.current?.focus();
  }, [expired]);

  async function signIn() {
    if (busy || !token.trim()) return;
    setError('');
    setBusy(true);
    try {
      await verifyToken(token.trim());
      setToken(token.trim());
      setValue('');
      setRenewed(true);
      clearSessionExpired();
    } catch (failure) {
      setError(failure instanceof ApiError && failure.status === 401 ? t('invalidToken') : t('apiUnavailable'));
      input.current?.focus();
    } finally { setBusy(false); }
  }
  // Enter signs in without submitting the dialog's own form.
  const onKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (event.key !== 'Enter') return;
    event.preventDefault();
    event.stopPropagation();
    void signIn();
  };

  if (!expired) return renewed ? <p role="status" data-session-renewed className="mt-4 rounded-control border border-line bg-surface-muted px-3 py-2 text-sm">{t('sessionRenewed')}</p> : null;
  return <div data-session-expired className="mt-4 space-y-3 rounded-control border border-danger-line bg-danger-subtle px-3 py-3 text-sm">
    <div role="alert" className="text-danger"><p className="font-semibold">{t('sessionExpiredTitle')}</p><p className="mt-1">{t('sessionExpiredDraftKept')}</p></div>
    {ssoName && <Button data-sso variant="secondary" icon={<LogIn />} onClick={() => { void sso(); }}>{t('ssoSignIn', { name: ssoName })}</Button>}
    {ssoError && <p role="alert" className="text-xs text-danger">{ssoError}</p>}
    <div className="space-y-1.5">
      <label htmlFor={`${id}-token`} className="block font-medium text-ink">{t('token')}</label>
      <div className="flex flex-wrap gap-2">
        <input ref={input} id={`${id}-token`} type="password" autoComplete="current-password" value={token} onChange={event => { setValue(event.target.value); setError(''); }} onKeyDown={onKeyDown} aria-invalid={Boolean(error)} aria-describedby={error ? `${id}-error` : undefined} className="min-w-[12rem] flex-1 rounded-control border border-line bg-surface px-3 py-2 font-mono text-sm text-ink outline-none focus:ring-2 focus:ring-accent" />
        <Button variant="secondary" icon={<KeyRound />} disabled={busy || !token.trim()} onClick={() => { void signIn(); }}>{busy ? t('verifying') : t('signInAgain')}</Button>
      </div>
      {error && <p id={`${id}-error`} className="text-xs text-danger">{error}</p>}
    </div>
  </div>;
}
