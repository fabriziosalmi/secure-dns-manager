/** Structured values an API error message depends on (docs/api.md, Errors). */
export type ErrorParams = Record<string, unknown>;

/**
 * A failed API request (MGMT-025). `message` is the server's English text,
 * kept as the fallback for a code the UI does not know; `code` is the stable
 * code the UI translates, with `params`; `requestId` is the ID an operator
 * quotes to find the server log line. Client-side failures (the read-only
 * demo, an unreachable server) use client codes of their own.
 */
export class ApiError extends Error {
  readonly status: number;
  readonly field?: string;
  /** The parsed JSON body of the failed response, when it had one. */
  readonly body?: unknown;
  readonly code?: string;
  readonly params: ErrorParams;
  readonly requestId?: string;

  constructor(message: string, status: number, field?: string, body?: unknown, options: { code?: string; requestId?: string | null } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.field = field;
    this.body = body;
    const parsed = body !== null && typeof body === 'object' ? body as Record<string, unknown> : {};
    const text = (value: unknown) => (typeof value === 'string' && value !== '' ? value : undefined);
    this.code = options.code ?? text(parsed.code);
    this.params = parsed.params !== null && typeof parsed.params === 'object' && !Array.isArray(parsed.params) ? parsed.params as ErrorParams : {};
    this.requestId = text(parsed.request_id) ?? text(options.requestId);
  }
}

/** A UI failure with a message key of its own, translated where it is shown. */
export class UiError extends Error {
  readonly key: string;

  constructor(key: string, message: string) {
    super(message);
    this.name = 'UiError';
    this.key = key;
  }
}
