import { useState, type FormEvent } from 'react';
import { Eye, KeyRound, LogIn, Network } from 'lucide-react';
import { Button } from '../components/ui/Button';
import { ApiError, setToken, verifyToken } from '../lib/api';
import { startSignIn } from '../lib/sso';
import { useSsoName } from '../lib/useSsoName';
import { useErrorText } from '../i18n/apiErrors';
import { useI18n } from '../i18n/I18nProvider';

/** `ssoError`: why a sign-in that came back from the identity provider failed. `expired`: the server rejected the previous token; the screen says so before asking for a new one. */
export function Login({ expired = false, ssoError = null, onLogin, onDemo }: { expired?: boolean; ssoError?: unknown; onLogin: () => void; onDemo: () => void }) {
  const { t } = useI18n();
  const [token, setValue] = useState('');
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);
  const { errorReport } = useErrorText();
  const ssoName = useSsoName();
  const [ssoBusy, setSsoBusy] = useState(false);
  const [ssoFailure, setSsoFailure] = useState<unknown>(ssoError);

  async function sso() {
    setSsoFailure(null);
    setSsoBusy(true);
    try { await startSignIn(); } catch (failure) { setSsoFailure(failure); setSsoBusy(false); }
  }

  async function submit(event: FormEvent) {
    event.preventDefault();
    setError('');
    setBusy(true);
    try {
      await verifyToken(token.trim());
      setToken(token.trim());
      onLogin();
    } catch (error) {
      setError(error instanceof ApiError && error.status === 401 ? t('invalidToken') : t('apiUnavailable'));
    } finally { setBusy(false); }
  }

  return (
    <main className="flex min-h-screen items-center justify-center bg-ground px-4 text-ink">
      <section className="w-full max-w-md rounded-panel border border-line bg-surface p-7 shadow-xl">
        <div className="mb-6 flex items-center gap-3"><span className="flex h-11 w-11 items-center justify-center rounded-xl bg-accent-subtle text-accent"><Network aria-hidden="true" /></span><div><p className="text-xs uppercase tracking-wide text-ink-subtle">{t('dnsControl')}</p><h1 className="text-xl font-semibold">{t('loginTitle')}</h1></div></div>
        {expired && <div role="alert" data-session-expired className="mb-5 rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger"><p className="font-semibold">{t('sessionExpiredTitle')}</p><p className="mt-1">{t('sessionExpiredSignIn')}</p></div>}
        {ssoFailure !== null && <p role="alert" data-sso-error className="mb-5 rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger">{errorReport(ssoFailure, t('ssoFailed'))}</p>}
        {ssoName && <>
          <Button variant="primary" data-sso className="w-full" icon={<LogIn />} disabled={ssoBusy} onClick={() => { void sso(); }}>{ssoBusy ? t('ssoLeaving') : t('ssoSignIn', { name: ssoName })}</Button>
          <Divider />
        </>}
        <p className="mb-5 text-sm text-ink-muted">{t('loginHint')}</p>
        <form onSubmit={submit} className="space-y-4">
          <label className="block text-sm font-medium" htmlFor="api-token">{t('token')}</label>
          <input id="api-token" type="password" autoComplete="current-password" required minLength={32} value={token} onChange={e => setValue(e.target.value)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 font-mono text-[13px] text-ink outline-none focus:ring-2 focus:ring-accent" />
          {error && <p role="alert" className="rounded-control border border-danger-line bg-danger-subtle px-3 py-2 text-sm text-danger">{error}</p>}
          <Button type="submit" variant={ssoName ? 'secondary' : 'primary'} disabled={busy} className="w-full" icon={<KeyRound />}>{busy ? t('verifying') : t('login')}</Button>
        </form>
        <Divider />
        <Button type="button" variant="secondary" className="w-full" icon={<Eye />} onClick={onDemo}>{t('demo')}</Button>
        <p className="mt-2 text-center text-xs text-ink-subtle">{t('demoHint')}</p>
        <p className="mt-5 text-xs text-ink-subtle">{t('tokenStorageHint')}</p>
      </section>
    </main>
  );
}

function Divider() {
  const { t } = useI18n();
  return <div className="my-5 flex items-center gap-3 text-xs text-ink-subtle"><span className="h-px flex-1 bg-line" />{t('or')}<span className="h-px flex-1 bg-line" /></div>;
}
