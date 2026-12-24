import { lazy, Suspense, useMemo } from 'react';
import { BrowserRouter, Navigate, Route, Routes } from 'react-router';
import { QueryClientProvider } from '@tanstack/react-query';
import { AppToaster } from './components/AppToaster';
import { Shell } from './components/Shell';
import { AccessProvider } from './components/AccessProvider';
import { useAccess } from './lib/access';
import { useI18n } from './i18n/I18nProvider';
import { createQueryClient } from './lib/queryClient';

const Zones = lazy(() => import('./pages/Zones').then(module => ({ default: module.Zones })));
const ZoneDetail = lazy(() => import('./pages/ZoneDetail').then(module => ({ default: module.ZoneDetail })));
const ForwardZones = lazy(() => import('./pages/ForwardZones').then(module => ({ default: module.ForwardZones })));
const Settings = lazy(() => import('./pages/Settings').then(module => ({ default: module.Settings })));
const Analytics = lazy(() => import('./pages/Analytics').then(module => ({ default: module.Analytics })));
const Audit = lazy(() => import('./pages/Audit').then(module => ({ default: module.Audit })));
const Status = lazy(() => import('./pages/Status').then(module => ({ default: module.Status })));
const Import = lazy(() => import('./pages/Import').then(module => ({ default: module.Import })));

export default function ManagementApp({ demo, onLogout }: { demo: boolean; onLogout: () => void }) {
  const client = useMemo(() => createQueryClient(), []);
  return <QueryClientProvider client={client}>
    <AccessProvider demo={demo}><Pages demo={demo} onLogout={onLogout} /></AccessProvider>
    <AppToaster />
  </QueryClientProvider>;
}

function Pages({ demo, onLogout }: { demo: boolean; onLogout: () => void }) {
  const { t } = useI18n();
  // A caller limited to zones has no server-wide page: its address leads to the zones.
  const { zonesOnly } = useAccess();
  return <BrowserRouter>
      <Routes>
        <Route element={<Shell demo={demo} onLogout={onLogout} />}>
          <Route index element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingZones')}</p>}><Zones /></Suspense>} />
          {!zonesOnly && <>
            <Route path="/import" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('importValidating')}</p>}><Import /></Suspense>} />
            <Route path="/forward-zones" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingForwardZones')}</p>}><ForwardZones /></Suspense>} />
            <Route path="/analytics" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingAnalytics')}</p>}><Analytics /></Suspense>} />
            <Route path="/audit" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingAudit')}</p>}><Audit /></Suspense>} />
          </>}
          <Route path="/zones/:zone" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingZone')}</p>}><ZoneDetail /></Suspense>} />
          <Route path="/settings" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingSettings')}</p>}><Settings /></Suspense>} />
          <Route path="/status" element={<Suspense fallback={<p className="py-12 text-center text-sm text-ink-muted" role="status">{t('loadingStatus')}</p>}><Status /></Suspense>} />
          <Route path="*" element={<Navigate to="/" replace />} />
        </Route>
      </Routes>
    </BrowserRouter>;
}
