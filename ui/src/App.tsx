import { lazy, Suspense, useState } from 'react';
import { ThemeProvider } from './components/ThemeProvider';
import { TableDensityProvider } from './components/TableDensityProvider';
import { I18nProvider, useI18n } from './i18n/I18nProvider';
import { returnFocus } from './lib/focusReturn';
import { getToken, isDemoMode, setDemoMode, setToken } from './lib/session';
import { clearSessionExpired, useSessionExpired, useSignInRequired } from './lib/sessionState';
import { Login } from './pages/Login';

const ManagementApp = lazy(() => import('./ManagementApp'));

function AppContent() {
  const [token, setAuth] = useState(getToken);
  const [demo, setDemo] = useState(isDemoMode);
  const expired = useSessionExpired();
  const signInRequired = useSignInRequired();
  const { t } = useI18n();

  // A rejected token leads to the sign-in screen only when no open dialog
  // holds a draft; such a dialog offers to sign in again in place instead.
  if (!demo && (!token || signInRequired)) return <Login
    expired={expired}
    onLogin={() => {
      clearSessionExpired();
      setDemoMode(false); setDemo(false); setAuth(getToken());
      // After sign-in, keyboard focus starts on the page's heading.
      returnFocus(null);
    }}
    onDemo={() => { clearSessionExpired(); setDemoMode(true); setDemo(true); }}
  />;

  const logout = () => { setToken(''); clearSessionExpired(); setDemoMode(false); setAuth(''); setDemo(false); };
  return <Suspense fallback={<p className="min-h-screen bg-ground py-12 text-center text-sm text-ink-muted" role="status">{t('loadingApp')}</p>}><ManagementApp demo={demo} onLogout={logout} /></Suspense>;
}

export default function App() {
  return <ThemeProvider><I18nProvider><TableDensityProvider><AppContent /></TableDensityProvider></I18nProvider></ThemeProvider>;
}
