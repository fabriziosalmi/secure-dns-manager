import { useState } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { KeyRound, Save, Trash2 } from 'lucide-react';
import toast from 'react-hot-toast';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { Button } from '../components/ui/Button';
import { isMessageKey, useI18n, type Locale } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { useTheme, type Theme } from '../components/ThemeProvider';
import { useTableDensity, type TableDensity } from '../components/TableDensityProvider';
import { SessionsSection } from '../components/SessionsSection';
import { CapabilitiesTable } from '../components/CapabilitiesTable';
import { serverModeText } from '../lib/capabilityText';
import { useCapabilities } from '../lib/serverStatus';
import { api } from '../lib/client';
import { ifMatch, type SettingItem, type SettingsDocument } from '../lib/api';
import { useAccess } from '../lib/access';
import { isDemoMode } from '../lib/session';

export function Settings() {
  const { locale, setLocale, t } = useI18n();
  const { errorReport } = useErrorText();
  const { theme, setTheme } = useTheme();
  const { density, setDensity } = useTableDensity();
  const capabilities = useCapabilities();
  const access = useAccess();
  const readOnly = !access.canWriteServer || isDemoMode();
  const queryClient = useQueryClient();

  const [draftValues, setDraftValues] = useState<Record<string, string>>({});
  const [secretDrafts, setSecretDrafts] = useState<Record<string, string>>({});
  const [savingKey, setSavingKey] = useState<string | null>(null);

  const settingsQuery = useQuery({
    queryKey: ['settings'],
    queryFn: () => api<SettingsDocument>('/settings'),
    enabled: !access.zonesOnly,
  });

  const updateSetting = useMutation({
    mutationFn: ({ key, payload, etag }: { key: string; payload: unknown; etag?: string }) => {
      setSavingKey(key);
      return api<SettingsDocument>('/settings', {
        method: 'PATCH',
        headers: ifMatch(etag),
        body: JSON.stringify({ settings: { [key]: payload } }),
      });
    },
    onSuccess: (updated, variables) => {
      setSavingKey(null);
      queryClient.setQueryData(['settings'], updated);
      setSecretDrafts(prev => ({ ...prev, [variables.key]: '' }));
      setDraftValues(prev => {
        const next = { ...prev };
        delete next[variables.key];
        return next;
      });
      toast.success(t('serverSettingsSaved', { key: variables.key }));
    },
    onError: error => {
      setSavingKey(null);
      toast.error(errorReport(error, t('serverSettingsSaveFailed')));
    },
  });

  const settingsDoc = settingsQuery.data && Array.isArray(settingsQuery.data.items)
    ? settingsQuery.data
    : null;
  const precedenceText = (settingsDoc?.precedence ?? ['env', 'database', 'config_file', 'default']).join(' > ');

  const sourceLabel = (source: string) => {
    const k = `serverSettingsSource_${source}`;
    return isMessageKey(k) ? t(k) : source;
  };
  const mutabilityLabel = (mutability: string) => {
    const k = `serverSettingsMut_${mutability}`;
    return isMessageKey(k) ? t(k) : mutability;
  };
  const reloadLabel = (reload: string) => {
    const k = `serverSettingsReload_${reload}`;
    return isMessageKey(k) ? t(k) : reload;
  };

  function renderSettingControl(item: SettingItem) {
    const busy = savingKey === item.key;
    if (item.is_secret) {
      if (item.mutability !== 'runtime') {
        return (
          <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${item.configured ? 'border-success-line bg-success-subtle text-success' : 'border-line bg-surface-muted text-ink-muted'}`}>
            {item.configured ? t('serverSettingsSecretConfigured') : t('serverSettingsSecretUnset')}
          </span>
        );
      }
      const secretInput = secretDrafts[item.key] ?? '';
      return (
        <div className="flex flex-wrap items-center gap-2">
          <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${item.configured ? 'border-success-line bg-success-subtle text-success' : 'border-line bg-surface-muted text-ink-muted'}`}>
            {item.configured ? t('serverSettingsSecretConfigured') : t('serverSettingsSecretUnset')}
          </span>
          <input
            type="password"
            autoComplete="new-password"
            aria-label={t('serverSettingsSecretInputLabel', { key: item.key })}
            placeholder={t('serverSettingsSecretPlaceholder')}
            disabled={readOnly || busy}
            value={secretInput}
            onChange={event => setSecretDrafts(prev => ({ ...prev, [item.key]: event.target.value }))}
            className="h-8 min-w-[200px] rounded-control border border-line bg-surface px-2.5 font-mono text-xs text-ink outline-none focus:ring-2 focus:ring-accent"
          />
          <Button
            variant="secondary"
            size="sm"
            icon={<KeyRound />}
            disabled={readOnly || busy || secretInput.length < 16}
            onClick={() => updateSetting.mutate({
              key: item.key,
              payload: { action: 'rotate', value: secretInput },
              etag: settingsDoc?.etag,
            })}
          >
            {busy ? t('serverSettingsSaving') : t('serverSettingsRotate')}
          </Button>
          {item.configured && (
            <Button
              variant="danger-outline"
              size="sm"
              icon={<Trash2 />}
              disabled={readOnly || busy}
              onClick={() => updateSetting.mutate({
                key: item.key,
                payload: { action: 'clear' },
                etag: settingsDoc?.etag,
              })}
            >
              {t('serverSettingsClear')}
            </Button>
          )}
        </div>
      );
    }

    if (item.mutability !== 'runtime') {
      return (
        <p className="font-mono text-sm font-semibold tabular-nums text-ink">
          {String(item.effective_value ?? '—')}{item.units ? ` ${item.units}` : ''}
        </p>
      );
    }

    const currentText = draftValues[item.key] ?? String(item.effective_value ?? '');
    const parsedNum = Number(currentText);
    const valid = currentText.trim() !== '' && Number.isInteger(parsedNum)
      && (item.min === null || parsedNum >= item.min)
      && (item.max === null || parsedNum <= item.max);

    return (
      <div className="flex flex-wrap items-center gap-2">
        <input
          type="number"
          aria-label={t('serverSettingsInputLabel', { key: item.key })}
          min={item.min ?? undefined}
          max={item.max ?? undefined}
          disabled={readOnly || busy}
          value={currentText}
          onChange={event => setDraftValues(prev => ({ ...prev, [item.key]: event.target.value }))}
          className="h-8 w-32 rounded-control border border-line bg-surface px-2.5 font-mono text-sm tabular-nums text-ink outline-none focus:ring-2 focus:ring-accent"
        />
        {item.units && <span className="text-xs text-ink-muted">{item.units}</span>}
        <Button
          variant="secondary"
          size="sm"
          icon={<Save />}
          disabled={readOnly || busy || !valid}
          onClick={() => updateSetting.mutate({
            key: item.key,
            payload: parsedNum,
            etag: settingsDoc?.etag,
          })}
        >
          {busy ? t('serverSettingsSaving') : t('serverSettingsSave')}
        </Button>
      </div>
    );
  }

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
    {!access.zonesOnly && !isDemoMode() && <SessionsSection />}
    {!access.zonesOnly && <Section
      title={t('serverSettingsTitle')}
      description={t('serverSettingsDescription', { precedence: precedenceText })}
      action={settingsDoc ? <span className="font-mono text-xs text-ink-muted">{t('serverSettingsRevision', { revision: settingsDoc.revision })}</span> : undefined}
    >
      {settingsQuery.isPending ? (
        <p className="text-sm text-ink-muted" role="status">{t('serverSettingsLoading')}</p>
      ) : settingsQuery.isError || !settingsDoc ? (
        <p className="text-sm text-danger-ink" role="alert">{t('serverSettingsUnavailable')}</p>
      ) : (
        <ul className="divide-y divide-line-subtle" data-runtime-settings>
          {settingsDoc.items.map(item => (
            <li key={item.key} data-setting-key={item.key} className="flex flex-col gap-3 py-3.5 first:pt-0 last:pb-0 lg:flex-row lg:items-center lg:justify-between">
              <div className="min-w-0 space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono text-sm font-semibold text-ink">{item.key}</span>
                  <span className="rounded-full border border-line bg-surface-muted px-2 py-0.5 text-xs text-ink-secondary">{sourceLabel(item.effective_source)}</span>
                  <span className="rounded-full border border-line bg-surface-muted px-2 py-0.5 text-xs text-ink-muted">{mutabilityLabel(item.mutability)}</span>
                  <span className="rounded-full border border-line bg-surface-muted px-2 py-0.5 text-xs text-ink-muted">{reloadLabel(item.reload_behavior)}</span>
                </div>
                <p className="text-xs text-ink-muted">{item.description}</p>
                <div className="flex flex-wrap gap-3 text-xs text-ink-muted">
                  {item.min !== null && item.max !== null && <span>{t('serverSettingsRange', { min: item.min, max: item.max })}</span>}
                  {!item.is_secret && item.default_value !== null && <span>{t('serverSettingsDefault', { value: String(item.default_value) })}</span>}
                </div>
              </div>
              <div className="shrink-0">{renderSettingControl(item)}</div>
            </li>
          ))}
        </ul>
      )}
    </Section>}
    <Section title={t('serverCapabilities')} description={t('capabilitiesDescription')}>
      <p className="mb-3 text-xs text-ink-muted" data-server-settings-boundary>{t('capabilitiesReadOnlyNote')}</p>
      {capabilities.isPending ? <p className="text-sm text-ink-muted" role="status">{t('loadingCapabilities')}</p> : capabilities.isError ? <p className="text-sm text-danger-ink" role="alert">{t('capabilitiesUnavailable')}</p> : <>
        <p className="mb-4 text-sm text-ink-secondary">{t('capabilitiesSummary', { server: capabilities.data.server_version, api: capabilities.data.api_schema_version, mode: serverModeText(t, capabilities.data.mode) })}</p>
        <CapabilitiesTable capabilities={capabilities.data} />
      </>}
    </Section>
  </div>;
}
