import { lazy, Suspense, useEffect, useState } from 'react';
import { ThemeProvider } from './components/ThemeProvider';
import { TableDensityProvider } from './components/TableDensityProvider';
import { I18nProvider, useI18n } from './i18n/I18nProvider';
import { returnFocus } from './lib/focusReturn';
import { endSession } from './lib/api';
import { getToken, isDemoMode, isSignInToken, setDemoMode, setToken } from './lib/session';
import { clearSessionExpired, useSessionExpired, useSignInRequired } from './lib/sessionState';
import { finishSignIn, handOverPopupSignIn } from './lib/sso';
import { Login } from './pages/Login';

const ManagementApp = lazy(() => import('./ManagementApp'));

function AppContent() {
  const [token, setAuth] = useState(getToken);
  const [demo, setDemo] = useState(isDemoMode);
  const expired = useSessionExpired();
  const signInRequired = useSignInRequired();
  const { t } = useI18n();
  // Set while a sign-in that comes back from the identity provider is finished.
  const [returning, setReturning] = useState(finishSignIn);
  const [ssoError, setSsoError] = useState<unknown>(null);
  const signedIn = () => {
    clearSessionExpired();
    setSsoError(null);
    setDemoMode(false); setDemo(false); setAuth(getToken());
    // After sign-in, keyboard focus starts on the page's heading.
    returnFocus(null);
  };
  useEffect(() => {
    if (!returning) return undefined;
    let current = true;
    returning.then(
      () => { if (current) { signedIn(); setReturning(null); } },
      (error: unknown) => { if (current) { setDemoMode(false); setDemo(false); setSsoError(error); setReturning(null); } },
    );
    return () => { current = false; };
    // Once per return from the provider.
  }, [returning]);

  if (returning) return <p className="min-h-screen bg-ground py-12 text-center text-sm text-ink-muted" role="status">{t('ssoFinishing')}</p>;

  // A rejected token leads to the sign-in screen only when no open dialog
  // holds a draft; such a dialog offers to sign in again in place instead.
  if (!demo && (!token || signInRequired)) return <Login
    expired={expired}
    ssoError={ssoError}
    onLogin={signedIn}
    onDemo={() => { clearSessionExpired(); setDemoMode(true); setDemo(true); }}
  />;

  const logout = () => { if (!demo && isSignInToken(getToken())) endSession(getToken()); setToken(''); clearSessionExpired(); setDemoMode(false); setAuth(''); setDemo(false); };
  return <Suspense fallback={<p className="min-h-screen bg-ground py-12 text-center text-sm text-ink-muted" role="status">{t('loadingApp')}</p>}><ManagementApp demo={demo} onLogout={logout} /></Suspense>;
}

/** The second window of a sign-in started in a dialog: it closes by itself. */
function PopupDone() {
  const { t } = useI18n();
  return <p className="min-h-screen bg-ground py-12 text-center text-sm text-ink-muted" role="status">{t('ssoPopupDone')}</p>;
}

export default function App() {
  const [popup] = useState(handOverPopupSignIn);
  return <ThemeProvider><I18nProvider><TableDensityProvider>{popup ? <PopupDone /> : <AppContent />}</TableDensityProvider></I18nProvider></ThemeProvider>;
}
