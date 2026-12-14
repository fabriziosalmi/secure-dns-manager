import { useMemo } from 'react';
import { ApiError, UiError, type ErrorParams } from '../lib/errors';
import { isMessageKey, useI18n, type MessageKey } from './I18nProvider';

export type Translate = (key: MessageKey, values?: Record<string, string | number>) => string;

/** Params as message values: a list reads as a comma-separated list. */
function values(params: ErrorParams): Record<string, string | number> {
  const result: Record<string, string | number> = {};
  for (const [name, value] of Object.entries(params)) {
    if (typeof value === 'string' || typeof value === 'number') result[name] = value;
    else if (Array.isArray(value)) result[name] = value.map(String).join(', ');
  }
  return result;
}

/**
 * The text of an error in the UI language (UI-005, MGMT-025). A server error
 * is translated by its stable code, filled in with its params; an import
 * record error names the record; an RDATA error quotes the DNS parser's
 * diagnostic, which is protocol text and stays as the server wrote it. Only
 * a code the UI does not know falls back to the server's English message.
 * The text never includes the request ID: see `errorReport`.
 */
export function errorText(error: unknown, t: Translate, fallback?: string): string {
  if (error instanceof ApiError) {
    const key = error.code ? `err_${error.code}` : '';
    let message: string;
    if (isMessageKey(key)) {
      message = t(key, values(error.params));
      const detail = error.params.detail;
      if (typeof detail === 'string' && detail !== '') message = `${message} ${t('errParserDetail', { detail })}`;
      const record = error.params.record;
      if (typeof record === 'number' || typeof record === 'string') message = t('errImportRecord', { record, message });
    } else {
      const serverMessage = (error.body as { error?: unknown } | null | undefined)?.error;
      message = typeof serverMessage === 'string' && serverMessage !== '' ? serverMessage
        : error.code === undefined && error.status > 0 ? t('errRequestFailed', { status: error.status })
        : error.message || fallback || t('errRequestFailed', { status: error.status });
    }
    return message;
  }
  if (error instanceof UiError && isMessageKey(error.key)) return t(error.key);
  if (error instanceof Error && error.message) return fallback ?? error.message;
  return fallback ?? String(error);
}

/**
 * `errorText` followed by the request ID when the server sent one, for a
 * notice, an alert or a toast: an operator quotes the ID to find the server
 * log line. Errors shown under the field they name use `errorText`.
 */
export function errorReport(error: unknown, t: Translate, fallback?: string): string {
  const text = errorText(error, t, fallback);
  return error instanceof ApiError && error.requestId ? `${text} ${t('errorRequestId', { id: error.requestId })}` : text;
}

/** `errorText` and `errorReport` in the current locale. */
export function useErrorText() {
  const { t } = useI18n();
  return useMemo(() => ({
    errorText: (error: unknown, fallback?: string) => errorText(error, t, fallback),
    errorReport: (error: unknown, fallback?: string) => errorReport(error, t, fallback),
  }), [t]);
}
