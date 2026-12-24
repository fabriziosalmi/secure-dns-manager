import { useState, type ChangeEvent } from 'react';
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query';
import { useNavigate } from 'react-router';
import { Clock, FileUp, RefreshCw, ShieldCheck, XCircle } from 'lucide-react';
import toast from 'react-hot-toast';
import { PageHeader } from '../components/ui/PageHeader';
import { Section } from '../components/ui/Section';
import { Button } from '../components/ui/Button';
import { api, zonePath } from '../lib/client';
import { ApiError, type Job, type JobList, type JobState } from '../lib/api';
import { isMessageKey, useI18n } from '../i18n/I18nProvider';
import { useErrorText } from '../i18n/apiErrors';
import { useAccess } from '../lib/access';
import { isDemoMode } from '../lib/session';
import type { ZoneExportDocument } from '../lib/zoneExport';
import type { RecordChange } from '../lib/importPreview';
import { ImportPreviewTable } from '../components/ImportPreviewTable';

type ImportMode = 'create' | 'replace';
interface CanonicalizationNotice {
  scope: string;
  owner: string;
  field: string;
  before: string;
  after: string;
}
interface ImportPreview {
  mode: ImportMode;
  zone: string;
  base_etag: string | null;
  source_serial: number;
  effective_serial: number;
  creates: number;
  updates: number;
  deletes: number;
  record_changes: RecordChange[];
  soa_changes: Array<{ field: string; current: unknown; imported: unknown; effective: unknown }>;
  conflicts: string[];
  /** One stable code per conflict (docs/api.md, Errors); absent from an older server. */
  conflict_codes?: string[];
  warnings: string[];
  warning_codes?: string[];
  canonicalization_notices?: CanonicalizationNotice[];
  plan_hash: string;
  preview_id?: string | null;
  preview_expires_at?: string | null;
}
interface ImportResult {
  zone: { name: string };
  changed: boolean;
  creates: number;
  updates: number;
  deletes: number;
}

/** The zone a BIND file is probably for: its `$ORIGIN`, else its name without the usual prefix and suffix. */
function guessZoneName(fileName: string, text: string): string {
  const origin = /^\$ORIGIN\s+(\S+\.)\s*(?:;.*)?$/im.exec(text)?.[1];
  if (origin && origin !== '.') return origin;
  const name = fileName.replace(/^db\./i, '').replace(/\.(?:zone|db|dns|hosts|txt)$/i, '');
  return name.includes('.') ? name : '';
}

const MAX_IMPORT_BYTES = 1024 * 1024;
const ACTIVE_JOB_STATES: ReadonlySet<JobState> = new Set(['queued', 'running', 'cancellation_requested']);

function jobBadgeStyle(state: JobState): string {
  switch (state) {
    case 'succeeded':
      return 'border-success-line bg-success-subtle text-success';
    case 'failed':
      return 'border-danger-line bg-danger-subtle text-danger';
    case 'cancellation_requested':
    case 'cancelled':
      return 'border-warning-line bg-warning-subtle text-warning-ink';
    default:
      return 'border-line bg-accent-subtle text-accent';
  }
}

export function Import() {
  const { t } = useI18n();
  const { errorReport } = useErrorText();
  // An import is a server write: the read-only demo offers none.
  const demo = isDemoMode();
  // Converting and checking a file changes nothing, so a read-only role may do it.
  const readOnly = !useAccess().canWriteServer || demo;
  const client = useQueryClient();
  const navigate = useNavigate();
  const [mode, setMode] = useState<ImportMode>('create');
  const [document, setDocument] = useState<ZoneExportDocument | null>(null);
  // The text of a BIND zone file: the server converts it to `document`.
  const [zoneFile, setZoneFile] = useState<string | null>(null);
  const [zoneName, setZoneName] = useState('');
  const [fileName, setFileName] = useState('');
  const [fileError, setFileError] = useState('');
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [confirmDeletes, setConfirmDeletes] = useState(false);
  const [cancellingId, setCancellingId] = useState<string | null>(null);

  const jobsQuery = useQuery({
    queryKey: ['jobs'],
    queryFn: () => api<JobList>('/jobs?limit=20'),
    refetchInterval: query => {
      const items = query.state.data?.items ?? [];
      return items.some(job => ACTIVE_JOB_STATES.has(job.state)) ? 2000 : false;
    },
  });

  const validate = useMutation({
    mutationFn: async () => {
      let source = document;
      if (zoneFile !== null) {
        source = await api<ZoneExportDocument>('/imports/convert', {
          method: 'POST', body: JSON.stringify({ zone: zoneName.trim(), zone_file: zoneFile }),
        });
        setDocument(source);
      }
      return api<ImportPreview>(`/imports/validate?mode=${mode}`, {
        method: 'POST', body: JSON.stringify(source),
      });
    },
    onSuccess: result => { setPreview(result); setConfirmDeletes(false); },
    onError: error => toast.error(errorReport(error, t('importFailed'))),
  });

  function buildApplyHeaders(): Headers {
    if (!document || !preview || !preview.preview_id) throw new Error(t('importPreviewRequired'));
    const headers = new Headers({
      'X-Import-Plan': preview.plan_hash,
      'X-Import-Preview-Id': preview.preview_id,
    });
    if (mode === 'create') headers.set('If-None-Match', '*');
    else if (preview.base_etag) headers.set('If-Match', preview.base_etag);
    return headers;
  }

  const apply = useMutation({
    mutationFn: () => {
      const headers = buildApplyHeaders();
      return api<ImportResult>(`/imports?mode=${mode}`, {
        method: 'POST', headers, body: JSON.stringify(document),
      });
    },
    onSuccess: async result => {
      await client.invalidateQueries({ queryKey: ['zones'] });
      toast.success(result.changed ? t('importApplied', { count: result.creates + result.updates + result.deletes }) : t('importNoChanges'));
      navigate(zonePath(result.zone.name));
    },
    onError: error => {
      setPreview(null);
      setConfirmDeletes(false);
      toast.error(error instanceof ApiError && error.status === 412 ? t('importStale') : errorReport(error, t('importFailed')));
    },
  });

  const applyAsync = useMutation({
    mutationFn: () => {
      const headers = buildApplyHeaders();
      return api<Job>(`/imports?mode=${mode}&async=true`, {
        method: 'POST', headers, body: JSON.stringify(document),
      });
    },
    onSuccess: async job => {
      setPreview(null);
      setConfirmDeletes(false);
      await client.invalidateQueries({ queryKey: ['jobs'] });
      await client.invalidateQueries({ queryKey: ['zones'] });
      toast.success(t('importQueuedAsync', { id: job.id }));
    },
    onError: error => {
      setPreview(null);
      setConfirmDeletes(false);
      toast.error(error instanceof ApiError && error.status === 412 ? t('importStale') : errorReport(error, t('importFailed')));
    },
  });

  const cancelJob = useMutation({
    mutationFn: (jobId: string) => {
      setCancellingId(jobId);
      return api<Job>(`/jobs/${encodeURIComponent(jobId)}`, { method: 'DELETE' });
    },
    onSuccess: async job => {
      setCancellingId(null);
      await client.invalidateQueries({ queryKey: ['jobs'] });
      await client.invalidateQueries({ queryKey: ['zones'] });
      const labelKey = `jobState_${job.state}`;
      const stateLabel = isMessageKey(labelKey) ? t(labelKey) : job.state;
      toast.success(t('jobsCancelDone', { state: stateLabel }));
    },
    onError: error => {
      setCancellingId(null);
      toast.error(errorReport(error, t('jobsCancelFailed')));
    },
  });

  async function selectFile(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    setDocument(null);
    setZoneFile(null);
    setPreview(null);
    setConfirmDeletes(false);
    setFileError('');
    setFileName(file?.name ?? '');
    if (!file) return;
    if (file.size > MAX_IMPORT_BYTES) {
      setFileError(t('importFileTooLarge'));
      event.currentTarget.value = '';
      return;
    }
    const text = await file.text();
    // No zone file starts with a brace.
    if (!text.trimStart().startsWith('{')) {
      if (text.trim() === '' || text.includes('\0')) { setFileError(t('importFileInvalid')); return; }
      setZoneName(guessZoneName(file.name, text));
      setZoneFile(text);
      return;
    }
    try {
      const parsed: unknown = JSON.parse(text);
      if (!parsed || typeof parsed !== 'object' || !('format' in parsed) || !('version' in parsed)
        || parsed.format !== 'secure-dns-manager.zone-export' || parsed.version !== 1) {
        throw new Error(t('importFileInvalid'));
      }
      setDocument(parsed as ZoneExportDocument);
    } catch {
      setFileError(t('importFileInvalid'));
    }
  }

  // A preview conflict or warning in the UI language, by its code; the
  // server's text only for a code this UI does not know.
  const previewText = (kind: 'importConflict' | 'importWarning', code: string | undefined, text: string) => {
    const key = `${kind}_${code ?? ''}`;
    return code && isMessageKey(key) && preview ? t(key, { source: preview.source_serial, effective: preview.effective_serial }) : text;
  };

  const jobStateText = (state: JobState) => {
    const key = `jobState_${state}`;
    return isMessageKey(key) ? t(key) : state;
  };

  const canApply = !readOnly && Boolean(preview && preview.preview_id && preview.conflicts.length === 0 && !apply.isPending && !applyAsync.isPending
    && (preview.deletes === 0 || confirmDeletes)
    && (mode === 'create' || preview.base_etag));

  const jobs = jobsQuery.data?.items ?? [];
  const retentionDays = jobsQuery.data?.retention_days ?? 7;

  return (
    <div className="space-y-6">
      <PageHeader eyebrow={t('navGroupDns')} title={t('importZone')} description={t('zoneImportDescription')} />
      {demo && <p data-demo-import-note className="rounded-panel border border-warning-line bg-warning-subtle px-4 py-3 text-[13px] text-warning-ink">{t('demoImportNote')}</p>}
      <Section title={t('importSource')} description={t('importFormatHelp')}>
        <div className="grid gap-5 p-5 md:grid-cols-2">
          <label className="space-y-2 text-sm font-medium text-ink">
            <span>{t('importFile')}</span>
            <input type="file" accept=".json,.zone,.db,.dns,.hosts,.txt,application/json,text/*" disabled={demo} onChange={event => { void selectFile(event); }}
              aria-invalid={Boolean(fileError)} aria-describedby={fileError ? 'import-file-error' : 'import-file-hint'}
              className="block w-full rounded-control border border-line bg-surface p-2 text-sm file:mr-3 file:rounded-control file:border-0 file:bg-accent-subtle file:px-3 file:py-1.5 file:font-semibold file:text-accent" />
            {fileError ? <span id="import-file-error" role="alert" className="block text-sm text-danger">{fileError}</span>
              : <span id="import-file-hint" className="block text-sm font-normal text-ink-muted">{fileName || t('importFileHint')}</span>}
          </label>
          {zoneFile !== null && <label className="space-y-2 text-sm font-medium text-ink md:order-last">
            <span>{t('importZoneName')}</span>
            <input value={zoneName} disabled={validate.isPending} required autoComplete="off" spellCheck={false} aria-describedby="import-zone-name-hint"
              onChange={event => { setZoneName(event.target.value); setDocument(null); setPreview(null); setConfirmDeletes(false); }}
              className="block w-full rounded-control border border-line bg-surface px-3 py-2 font-mono text-sm outline-none focus:ring-2 focus:ring-accent" />
            <span id="import-zone-name-hint" className="block text-sm font-normal text-ink-muted">{t('importZoneNameHelp')}</span>
          </label>}
          <label className="space-y-2 text-sm font-medium text-ink">
            <span>{t('importMode')}</span>
            <select value={mode} disabled={demo} onChange={event => { setMode(event.target.value as ImportMode); setPreview(null); setConfirmDeletes(false); }}
              className="block w-full rounded-control border border-line bg-surface px-3 py-2 text-sm outline-none focus:ring-2 focus:ring-accent">
              <option value="create">{t('importCreateMode')}</option>
              <option value="replace">{t('importReplaceMode')}</option>
            </select>
            <span className="block text-sm font-normal text-ink-muted">{mode === 'create' ? t('importCreateHelp') : t('importReplaceHelp')}</span>
          </label>
        </div>
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-line-subtle px-5 py-4">
          <p className="flex items-center gap-2 text-sm text-ink-muted"><ShieldCheck className="h-4 w-4" aria-hidden="true" />{t('importPreviewNoEffects')}</p>
          <Button variant="primary" icon={<FileUp />} disabled={demo || (zoneFile === null ? !document : zoneName.trim() === '') || validate.isPending || apply.isPending || applyAsync.isPending}
            onClick={() => { setPreview(null); validate.mutate(); }}>
            {validate.isPending ? t('importValidating') : t('importReview')}
          </Button>
        </div>
      </Section>

      {preview && <Section title={t('importPreviewTitle', { zone: preview.zone })} description={t('importPreviewDescription')}>
        <div className="grid grid-cols-2 gap-3 p-5 sm:grid-cols-4">
          <Count label={t('importCreates')} count={preview.creates} />
          <Count label={t('importUpdates')} count={preview.updates} />
          <Count label={t('importDeletes')} count={preview.deletes} danger />
          <div className="rounded-control border border-line bg-surface-muted p-3"><p className="text-xs text-ink-muted">{t('importSerials')}</p><p className="mt-1 font-mono text-sm tabular-nums">{preview.source_serial} → {preview.effective_serial}</p></div>
        </div>
        {preview.conflicts.length > 0 && <div role="alert" className="mx-5 mb-4 rounded-control border border-danger-line bg-danger-subtle px-8 py-3 text-sm text-danger"><ul className="list-disc">{preview.conflicts.map((issue, index) => <li key={issue} data-import-conflict={preview.conflict_codes?.[index]}>{previewText('importConflict', preview.conflict_codes?.[index], issue)}</li>)}</ul></div>}
        {preview.warnings.length > 0 && <ul className="mx-5 mb-4 list-disc rounded-control border border-warning-line bg-warning-subtle px-8 py-3 text-sm text-warning">{preview.warnings.map((warning, index) => <li key={warning} data-import-warning={preview.warning_codes?.[index]}>{previewText('importWarning', preview.warning_codes?.[index], warning)}</li>)}</ul>}
        {preview.canonicalization_notices && preview.canonicalization_notices.length > 0 && <div data-canonicalization-notices className="mx-5 mb-4 rounded-control border border-line bg-surface-muted px-4 py-3 text-xs text-ink-muted"><ul className="space-y-1 font-mono">{preview.canonicalization_notices.map((notice, index) => <li key={`${notice.scope}-${notice.owner}-${notice.field}-${index}`}>{notice.scope} {notice.owner} ({notice.field}): {notice.before} → {notice.after}</li>)}</ul></div>}
        {preview.soa_changes.length > 0 && <div role="region" aria-label={t('importSoaChanges')} tabIndex={0} className="mx-5 mb-5 overflow-x-auto rounded-panel border border-line outline-none focus-visible:ring-2 focus-visible:ring-accent"><table className="w-full text-left text-sm"><thead className="bg-surface-muted text-xs font-medium text-ink-muted"><tr><th className="px-4 py-2">{t('field')}</th><th className="px-4 py-2">{t('current')}</th><th className="px-4 py-2">{t('imported')}</th><th className="px-4 py-2">{t('importEffective')}</th></tr></thead><tbody>{preview.soa_changes.map(change => <tr key={change.field} className="border-t border-line-subtle"><th scope="row" className="px-4 py-2 font-medium">{change.field}</th><td className="px-4 py-2 font-mono">{String(change.current)}</td><td className="px-4 py-2 font-mono">{String(change.imported)}</td><td className="px-4 py-2 font-mono">{String(change.effective)}</td></tr>)}</tbody></table></div>}
        <div className="px-5 pb-5">
          {preview.record_changes.length === 0 ? <p className="rounded-control border border-line bg-surface-muted p-4 text-sm text-ink-muted">{t('importNoRecordChanges')}</p>
            : <ImportPreviewTable key={preview.plan_hash} changes={preview.record_changes} />}
          {preview.deletes > 0 && <label className="mt-4 flex items-start gap-2 text-sm text-danger"><input type="checkbox" checked={confirmDeletes} onChange={event => setConfirmDeletes(event.target.checked)} className="mt-0.5 accent-current" />{t('importConfirmDeletes')}</label>}
          <div className="mt-5 flex flex-wrap justify-end gap-3">
            <Button variant="secondary" icon={<Clock />} disabled={!canApply} onClick={() => applyAsync.mutate()}>
              {applyAsync.isPending ? t('importQueueingAsync') : t('importApplyAsync')}
            </Button>
            <Button variant="primary" disabled={!canApply} onClick={() => apply.mutate()}>
              {apply.isPending ? t('importApplying') : mode === 'replace' ? t('importReplaceAction', { zone: preview.zone }) : t('importCreateAction', { zone: preview.zone })}
            </Button>
          </div>
        </div>
      </Section>}

      <Section
        title={t('jobsTitle')}
        description={t('jobsDescription', { days: retentionDays })}
        action={
          <Button variant="secondary" icon={<RefreshCw />} disabled={jobsQuery.isFetching} onClick={() => { void jobsQuery.refetch(); }}>
            {t('jobsRefresh')}
          </Button>
        }
      >
        <div className="p-5" data-jobs-panel>
          {jobsQuery.isLoading ? (
            <p className="text-sm text-ink-muted" role="status">{t('jobsLoading')}</p>
          ) : jobs.length === 0 ? (
            <p className="rounded-control border border-line bg-surface-muted p-4 text-sm text-ink-muted">{t('jobsEmpty')}</p>
          ) : (
            <div
              role="region"
              aria-label={t('jobsTitle')}
              tabIndex={0}
              className="overflow-x-auto rounded-panel border border-line outline-none focus-visible:ring-2 focus-visible:ring-accent"
            >
              <table className="w-full text-left text-sm">
                <thead className="bg-surface-muted text-xs font-medium text-ink-muted">
                  <tr>
                    <th className="px-4 py-2.5">{t('jobsColId')}</th>
                    <th className="px-4 py-2.5">{t('jobsColZone')}</th>
                    <th className="px-4 py-2.5">{t('jobsColState')}</th>
                    <th className="px-4 py-2.5">{t('jobsColProgress')}</th>
                    <th className="px-4 py-2.5">{t('jobsColUpdated')}</th>
                    <th className="px-4 py-2.5 text-right">{t('jobsColActions')}</th>
                  </tr>
                </thead>
                <tbody>
                  {jobs.map(job => {
                    const percent = Math.max(0, Math.min(100, job.progress_percent));
                    const canCancel = !readOnly && (job.state === 'queued' || job.state === 'running');
                    return (
                      <tr key={job.id} data-job-row={job.id} data-job-state={job.state} className="border-t border-line-subtle align-top">
                        <th scope="row" className="px-4 py-3 font-mono text-xs font-medium text-ink">{job.id}</th>
                        <td className="px-4 py-3 font-mono text-xs text-ink">{job.target_zone ?? '—'}</td>
                        <td className="px-4 py-3">
                          <span className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-medium ${jobBadgeStyle(job.state)}`}>
                            {jobStateText(job.state)}
                          </span>
                          {job.error_code && (
                            <p data-job-error={job.error_code} className="mt-1 text-xs text-danger">
                              {job.error_code}{job.error_message ? `: ${job.error_message}` : ''}
                            </p>
                          )}
                        </td>
                        <td className="px-4 py-3">
                          <div className="min-w-[140px] space-y-1">
                            <div
                              role="progressbar"
                              aria-label={t('jobsProgressLabel', { id: job.id })}
                              aria-valuenow={percent}
                              aria-valuemin={0}
                              aria-valuemax={100}
                              className="h-2 w-full overflow-hidden rounded-full bg-surface-muted"
                            >
                              <div className="h-full bg-accent transition-all" style={{ width: `${percent}%` }} />
                            </div>
                            <p className="text-xs tabular-nums text-ink-muted">{percent}% · {job.progress_message}</p>
                          </div>
                        </td>
                        <td className="px-4 py-3 font-mono text-xs tabular-nums text-ink-muted">{job.completed_at ?? job.updated_at}</td>
                        <td className="px-4 py-3 text-right">
                          {canCancel && (
                            <Button
                              variant="secondary"
                              size="sm"
                              icon={<XCircle />}
                              disabled={cancellingId === job.id}
                              onClick={() => cancelJob.mutate(job.id)}
                            >
                              {cancellingId === job.id ? t('jobsCancelling') : t('jobsCancel')}
                            </Button>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </Section>
    </div>
  );
}

function Count({ label, count, danger = false }: { label: string; count: number; danger?: boolean }) {
  return <div className={`rounded-control border p-3 ${danger && count > 0 ? 'border-danger-line bg-danger-subtle text-danger' : 'border-line bg-surface-muted text-ink'}`}><p className="text-xs text-ink-muted">{label}</p><p className="mt-1 text-xl font-semibold tabular-nums">{count.toLocaleString()}</p></div>;
}
