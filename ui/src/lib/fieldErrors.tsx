import { ApiError } from './errors';

/** How an error reads in the UI language (i18n/apiErrors: errorText and errorReport). */
export interface ErrorWording {
  errorText: (error: unknown) => string;
  errorReport: (error: unknown) => string;
}

/**
 * Places a server validation error under the field it names (the API returns
 * `field`), with aria-invalid and aria-describedby on that field. An error that
 * names no field the form shows stays a dialog alert (`notice`), with the
 * request ID an operator can quote. Shared by the create-zone and SOA dialogs.
 */
export function fieldErrors<K extends string>(error: unknown, fields: ReadonlySet<string>, idPrefix: string, wording: ErrorWording) {
  const fieldError = error instanceof ApiError && error.field && fields.has(error.field) ? error : null;
  const message = (key: K) => fieldError?.field === key ? wording.errorText(fieldError) : '';
  const id = (key: K) => `${idPrefix}-${key}-error`;
  return {
    fieldError,
    notice: error instanceof Error && !fieldError ? wording.errorReport(error) : null,
    inputProps: (key: K) => ({ 'aria-invalid': Boolean(message(key)), 'aria-describedby': message(key) ? id(key) : undefined }),
    text: (key: K) => message(key) ? <span id={id(key)} className="block text-xs font-normal text-danger" role="alert">{message(key)}</span> : null,
  };
}
