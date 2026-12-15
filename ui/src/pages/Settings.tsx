import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { useI18n, type Locale } from '../i18n/I18nProvider';
import { useTheme, type Theme } from '../components/ThemeProvider';
import { useTableDensity, type TableDensity } from '../components/TableDensityProvider';
import { CapabilitiesTable } from '../components/CapabilitiesTable';
import { serverModeText } from '../lib/capabilityText';
import { useCapabilities } from '../lib/serverStatus';

export function Settings() {
  const { locale, setLocale, t } = useI18n();
  const { theme, setTheme } = useTheme();
  const { density, setDensity } = useTableDensity();
  const capabilities = useCapabilities();
  return <div className="space-y-6">
    <PageHeader eyebrow={t('navGroupSystem')} title={t('settings')} description={t('settingsDescription')} />
    <Section title={t('appearance')} description={t('appearanceHint')}>
      <div className="grid gap-5 sm:grid-cols-2">
        <label className="block space-y-1.5 text-sm font-medium" htmlFor="theme-setting">{t('themeMode')}
          <select id="theme-setting" value={theme} onChange={event => setTheme(event.target.value as Theme)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent">
            <option value="auto">{t('themeSystem')}</option><option value="light">{t('themeLight')}</option><option value="dark">{t('themeDark')}</option>
          </select>
        </label>
        <label className="block space-y-1.5 text-sm font-medium" htmlFor="locale-setting">{t('language')}
          <select id="locale-setting" value={locale} onChange={event => setLocale(event.target.value as Locale)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent">
            <option value="it">{t('italian')}</option><option value="en">{t('english')}</option>
          </select>
        </label>
      </div>
    </Section>
    <Section title={t('tableDisplay')} description={t('tableDisplayHint')}>
      <label className="block max-w-md space-y-1.5 text-sm font-medium" htmlFor="table-density-setting">{t('tableDensity')}
        <select id="table-density-setting" value={density} onChange={event => setDensity(event.target.value as TableDensity)} className="h-control w-full rounded-control border border-line bg-surface-muted px-2.5 text-[13px] outline-none focus:ring-2 focus:ring-accent">
          <option value="comfortable">{t('densityComfortable')}</option><option value="compact">{t('densityCompact')}</option>
        </select>
      </label>
    </Section>
    <Section title={t('serverCapabilities')} description={t('capabilitiesDescription')}>
      <p className="mb-3 text-xs text-ink-muted" data-server-settings-boundary>{t('capabilitiesReadOnlyNote')}</p>
      {capabilities.isPending ? <p className="text-sm text-ink-muted" role="status">{t('loadingCapabilities')}</p> : capabilities.isError ? <p className="text-sm text-danger-ink" role="alert">{t('capabilitiesUnavailable')}</p> : <>
        <p className="mb-4 text-sm text-ink-secondary">{t('capabilitiesSummary', { server: capabilities.data.server_version, api: capabilities.data.api_schema_version, mode: serverModeText(t, capabilities.data.mode) })}</p>
        <CapabilitiesTable capabilities={capabilities.data} />
      </>}
    </Section>
  </div>;
}
