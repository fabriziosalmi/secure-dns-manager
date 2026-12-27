import { ApiError, UiError } from './errors';
import { getToken, setToken } from './session';
import { markSessionExpired } from './sessionState';

export interface Zone {
  id: number;
  name: string;
  soa_mname: string;
  soa_rname: string;
  soa_serial: number;
  soa_refresh: number;
  soa_retry: number;
  soa_expire: number;
  soa_minimum: number;
  soa_ttl: number;
  active: boolean;
  revision: number;
  etag: string;
}
export interface DnsRecord {
  id: number;
  zone_id: number;
  name: string;
  rtype: string;
  rclass: string;
  ttl: number;
  rdata: string;
  active: boolean;
}

/**
 * GET /api/v1/health (src/api/health.rs). The server answers 200 with every
 * component "ok", or 503 with the same shape and the degraded component
 * "unavailable". Older servers may omit `listeners`.
 */
export interface RpzHealthSnapshot {
  status: string;
  last_reload_ok_at_unix_ms?: number;
  last_reload_error?: string;
  last_reload_error_at_unix_ms?: number;
}
export interface ApiHealth {
  status: string;
  process: string;
  database: string;
  listeners?: string;
  rpz?: RpzHealthSnapshot;
  /** Persistent operator warnings, such as explicitly open recursion (REC-009). */
  warnings: string[];
}
export interface AuditEvent {
  id: number;
  occurred_at: string;
  request_id: string;
  actor: string;
  actor_role: string;
  action: string;
  outcome: 'committed' | 'denied' | string;
  resource_type: string;
  resource_name: string;
  zone_name: string;
  zone_revision: number | null;
  detail: Record<string, unknown>;
  prev_hash?: string;
  event_hash?: string;
}
export type JobState =
  | 'queued'
  | 'running'
  | 'succeeded'
  | 'failed'
  | 'cancellation_requested'
  | 'cancelled';
export interface Job {
  id: string;
  kind: string;
  state: JobState;
  actor: string;
  target_zone: string | null;
  progress_percent: number;
  progress_message: string;
  result: Record<string, unknown> | null;
  error_code: string | null;
  error_message: string | null;
  retention_days: number;
  created_at: string;
  started_at: string | null;
  completed_at: string | null;
  updated_at: string;
}
export interface JobList {
  items: Job[];
  retention_days: number;
}
export interface SettingItem {
  key: string;
  category: string;
  value_type: 'integer' | 'boolean' | 'string' | 'secret' | string;
  units: string | null;
  min: number | null;
  max: number | null;
  default_value: unknown;
  effective_value: unknown;
  effective_source: 'env' | 'database' | 'config_file' | 'default' | string;
  mutability: 'runtime' | 'restart_required' | 'read_only' | string;
  reload_behavior: 'immediate' | 'restart_required' | 'none' | string;
  is_secret: boolean;
  configured: boolean;
  updated_at: string | null;
  description: string;
}
export interface SettingsDocument {
  schema_version: number;
  revision: number;
  etag: string;
  precedence: string[];
  items: SettingItem[];
}
export type ForwardZoneTransport = 'plain' | 'dot' | 'doh' | 'doq';
export interface ForwardZone {
  name: string;
  transport: ForwardZoneTransport;
  forwarders: { address: string; server_name: string | null; path: string | null; custom_ca: boolean }[];
  dnssec: boolean;
  source: 'database' | 'config_file';
  overrides_config_file: boolean;
  updated_at: string | null;
}
export interface ForwardZonesDocument {
  revision: number;
  /** The revision in force on the server that answered. */
  applied_revision: number;
  etag: string;
  resolver_enabled: boolean;
  items: ForwardZone[];
}
/** One read of the health endpoint: its body and the HTTP status it came with. */
export interface HealthReading { health: ApiHealth; httpStatus: number }
export interface TransportDirectionCapability {
  implementation: 'implemented' | 'partially_supported' | 'unsupported';
  state: 'enabled' | 'disabled';
  addresses?: string[];
}
export interface ApiCapabilities {
  schema_version: number;
  server_version: string;
  api_schema_version: string;
  mode: 'resolver' | 'authoritative' | 'both';
  resolution_mode?: 'iterative' | 'forwarder' | 'none';
  transports: Record<string, {
    listener: TransportDirectionCapability;
    upstream: TransportDirectionCapability;
    limits?: Record<string, number>;
    trust_profile?: Record<string, unknown>;
    limitations?: string[];
  }>;
}
export interface CacheFlushResponse {
  scope: 'all' | 'name' | string;
  name: string | null;
  entries_before: number;
  entries_after: number;
  flushed_entries: number;
}
export interface DiagnosticsRecord {
  name: string;
  rtype: string;
  rclass: string;
  ttl: number;
  rdata: string;
}
export interface DiagnosticsQueryResponse {
  name: string;
  rtype: string;
  rcode: string;
  authoritative: boolean;
  authenticated_data: boolean;
  truncated: boolean;
  recursion_available: boolean;
  duration_ms: number;
  answers: DiagnosticsRecord[];
  authority: DiagnosticsRecord[];
  additional: DiagnosticsRecord[];
}
export interface RuntimeStats {
  schema_version: number;
  boot_id?: string;
  started_at_unix_ms?: number;
  sampled_at_unix_ms: number;
  cache: {
    entries: number;
    max_entries: number;
    estimated_bytes: number;
    max_estimated_bytes: number;
    hits: number;
    misses: number;
    insertions: number;
    rejected_admissions: number;
    evictions: number;
  };
  udp: {
    inflight_rejections: number;
    resolution_timeouts: number;
    inflight_limit: number;
  };
}
export interface ZoneInventorySummary {
  total_zones: number;
  active_zones: number;
  inactive_zones: number;
  total_records: number;
  active_records: number;
}
export interface QueryStatsSummary {
  total: number;
  by_transport: Record<string, number>;
  by_rcode: Record<string, number>;
  by_path: Record<string, number>;
}
export interface GlobalStats extends RuntimeStats {
  zones?: ZoneInventorySummary;
  queries?: QueryStatsSummary;
}
export interface ZoneStats {
  schema_version: number;
  zone: string;
  active: boolean;
  revision: number;
  soa_serial: number;
  total_records: number;
  active_records: number;
  inactive_records: number;
  records_by_type: Record<string, number>;
  queries: {
    total: number;
    noerror: number;
    nxdomain: number;
    nodata: number;
  };
  boot_id?: string;
  started_at_unix_ms?: number;
  sampled_at_unix_ms: number;
}

/** One page of a collection; `next_cursor` is null on the last page (API-002). */
export interface Page<T> {
  items: T[];
  next_cursor: string | null;
}

export interface DnssecKeyView {
  role: 'ksk' | 'zsk';
  state: 'published' | 'active' | 'retired' | 'introduced' | 'withdrawn';
  algorithm: string;
  algorithm_code: number;
  flags: number;
  key_tag: number;
  created_at_unix: number;
  state_since_unix: number;
  ds_published_at_unix: number | null;
  public_key_b64: string;
}

export interface DsRecordView {
  key_tag: number;
  algorithm: number;
  digest_type: number;
  digest_hex: string;
  presentation: string;
  parent: 'publish' | 'wait' | 'remove';
}

/** A step that a key rollover in progress waits for (RFC 6781 §4.1). */
export interface DnssecNextStepView {
  action: 'activate_zsk' | 'purge_retired' | 'ds_published' | 'finish_ksk_rollover' | 'advance_algorithm_rollover';
  key_tag: number;
  not_before_unix: number;
}

export interface ZoneDnssecResponse {
  zone: string;
  online_signing_enabled: boolean;
  zone_signed: boolean;
  algorithm: string | null;
  denial: string | null;
  keys: DnssecKeyView[];
  ds_records: DsRecordView[];
  next_steps: DnssecNextStepView[];
}

export type ZoneDnssecActionKind =
  | 'resign'
  | 'prepublish_zsk'
  | 'activate_zsk'
  | 'purge_retired'
  | 'start_ksk_rollover'
  | 'ds_published'
  | 'finish_ksk_rollover'
  | 'start_algorithm_rollover'
  | 'advance_algorithm_rollover'
  | 'cancel_algorithm_rollover';

export interface ZoneDnssecActionResponse {
  zone: string;
  action: string;
  new_key_tag: number | null;
  purged_count: number | null;
  resigned: boolean;
  keys: DnssecKeyView[];
  ds_records: DsRecordView[];
  next_steps: DnssecNextStepView[];
}

export interface ZoneTransfersResponse {
  zone: string;
  transfers_enabled: boolean;
  require_tsig: boolean;
  allow_transfer: string[];
  allow_notify: string[];
  allow_update: string[];
  ddns_enabled: boolean;
  also_notify: string[];
  allowed_tsig_keys: string[];
  notify_tsig_key: string | null;
  current_serial: number | null;
  ixfr_journal_entries: number;
  ixfr_oldest_serial: number | null;
  ixfr_newest_serial: number | null;
}

export interface SecondaryZoneView {
  zone: string;
  primaries: string[];
  tsig_key: string | null;
  loaded: boolean;
  current_serial: number | null;
  min_refresh_secs: number;
  max_refresh_secs: number;
}

export interface SecondaryZonesResponse {
  secondary_zones: SecondaryZoneView[];
}

export interface SecondaryRefreshResponse {
  zone: string;
  triggered: boolean;
  current_serial: number | null;
}

export interface NotifyTargetResult {
  target: string;
  status: 'ok' | 'rejected' | 'error';
  rcode: string | null;
  error: string | null;
}

export interface ZoneNotifyResponse {
  zone: string;
  tsig_key: string | null;
  targets_attempted: number;
  targets_succeeded: number;
  results: NotifyTargetResult[];
}

const API_ROOT = `${(import.meta.env.VITE_API_URL as string | undefined)?.replace(/\/$/, '') ?? ''}/api/v1`;
export { ApiError };
export { getToken, setToken } from './session';

/** A response body together with the zone ETag the same response carried, if any. */
export interface ApiResult<T> { data: T; etag: string | null }

/**
 * fetch, with a network failure (no response at all) turned into an
 * ApiError with the client code `network_unavailable`, so the UI can say so
 * in its own language instead of showing the browser's message.
 */
async function send(url: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(url, init);
  } catch (error) {
    if (error instanceof DOMException && error.name === 'AbortError') throw error;
    throw new ApiError(error instanceof Error ? error.message : String(error), 0, undefined, undefined, { code: 'network_unavailable' });
  }
}

export async function api<T>(path: string, init: RequestInit = {}): Promise<T> {
  return (await apiWithEtag<T>(path, init)).data;
}

/**
 * The If-Match header that pins a write to one version of its zone (MGMT-024):
 * the ETag that came with the data the operator was shown in the dialog or
 * confirmation that sends the write. Without one the header is left out, and
 * the server answers 428; it is never filled in from another response.
 */
export const ifMatch = (etag: string | null | undefined): HeadersInit | undefined => etag ? { 'If-Match': etag } : undefined;

/**
 * Like `api`, but also returns the response ETag, so a caller can pin a later
 * write to exactly the version it showed. A request carries only the headers
 * its caller passed: no write is given an If-Match the caller did not choose,
 * so a write is never re-based on a newer version that some other read of the
 * same zone happened to return (`ifMatch`).
 */
export async function apiWithEtag<T>(path: string, init: RequestInit = {}): Promise<ApiResult<T>> {
  const headers = new Headers(init.headers);
  const token = getToken();
  headers.set('Accept', 'application/json');
  headers.set('Authorization', `Bearer ${token}`);
  if (init.body !== undefined) headers.set('Content-Type', 'application/json');
  const response = await send(`${API_ROOT}${path}`, { ...init, headers, credentials: 'same-origin' });
  if (response.status === 401) {
    // The token is no longer accepted. The session is marked expired, not torn
    // down here: an open dialog keeps its draft and offers to sign in again.
    setToken('');
    markSessionExpired();
    window.dispatchEvent(new Event('rdns-auth-invalid'));
  }
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    let field: string | undefined;
    let body: unknown;
    try {
      body = await response.json();
      const parsed = body as { error?: string; field?: string } | null;
      message = parsed?.error ?? message;
      field = parsed?.field;
    } catch { /* use status fallback */ }
    throw new ApiError(message, response.status, field, body, { requestId: response.headers.get('X-Request-Id') });
  }
  const etag = response.headers.get('ETag');
  if (response.status === 204) return { data: undefined as T, etag };
  return { data: await response.json() as T, etag };
}

/**
 * Checks a health body and keeps every field the server sent, warnings
 * included. A body that is not a health payload throws, so a malformed answer
 * is never shown as a reading.
 */
export function parseHealth(value: unknown): ApiHealth {
  const body = value as Partial<Record<keyof ApiHealth, unknown>> | null;
  if (!body || typeof body !== 'object'
    || typeof body.status !== 'string' || typeof body.process !== 'string' || typeof body.database !== 'string') {
    throw new UiError('errHealthPayload', 'The health response is not a health payload');
  }
  if (body.listeners !== undefined && typeof body.listeners !== 'string') {
    throw new Error('The health response has a malformed listeners field');
  }
  if (body.warnings !== undefined && !(Array.isArray(body.warnings) && body.warnings.every(item => typeof item === 'string'))) {
    throw new UiError('errHealthPayload', 'The health response has malformed warnings');
  }
  const rpzRaw = body.rpz as Partial<RpzHealthSnapshot> | undefined;
  const rpz = rpzRaw && typeof rpzRaw === 'object' && typeof rpzRaw.status === 'string'
    ? {
      status: rpzRaw.status,
      ...(typeof rpzRaw.last_reload_ok_at_unix_ms === 'number' ? { last_reload_ok_at_unix_ms: rpzRaw.last_reload_ok_at_unix_ms } : {}),
      ...(typeof rpzRaw.last_reload_error === 'string' ? { last_reload_error: rpzRaw.last_reload_error } : {}),
      ...(typeof rpzRaw.last_reload_error_at_unix_ms === 'number' ? { last_reload_error_at_unix_ms: rpzRaw.last_reload_error_at_unix_ms } : {}),
    }
    : undefined;
  return {
    status: body.status,
    process: body.process,
    database: body.database,
    ...(body.listeners !== undefined ? { listeners: body.listeners } : {}),
    ...(rpz !== undefined ? { rpz } : {}),
    warnings: [...(body.warnings ?? [])] as string[],
  };
}

/**
 * Reads GET /health. A 503 that carries the per-component body is a reading
 * (the process answers, the database does not), not a failure: it resolves
 * with httpStatus 503. Anything else that is not 200 still throws.
 */
export async function readHealth(): Promise<HealthReading> {
  try {
    return { health: parseHealth(await api<unknown>('/health')), httpStatus: 200 };
  } catch (error) {
    if (error instanceof ApiError && error.status === 503 && error.body !== undefined) {
      return { health: parseHealth(error.body), httpStatus: 503 };
    }
    throw error;
  }
}

/** The server rejected the token: the session expired (lib/sessionState). */
export const isSessionExpiredError = (error: unknown) => error instanceof ApiError && error.status === 401;

export const zonePath = (name: string) => `/zones/${encodeURIComponent(name.replace(/\.$/, ''))}`;
export const recordsPath = (name: string) => `${zonePath(name)}/records`;

export async function verifyToken(token: string): Promise<void> {
  const response = await send(`${API_ROOT}/zones`, { headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' } });
  if (!response.ok) {
    let message = `Request failed (${response.status})`;
    let body: unknown;
    try {
      body = await response.json();
      message = (body as { error?: string } | null)?.error ?? message;
    } catch { /* status fallback */ }
    throw new ApiError(message, response.status, undefined, body, { requestId: response.headers.get('X-Request-Id') });
  }
}

export interface ZoneRole { zone: string; role: 'admin' | 'readonly' }
/** GET /auth/session: `role` is null for a caller limited to `zones`. */
export interface CurrentSession { principal: string; kind: 'token' | 'oidc'; role: 'admin' | 'readonly' | null; zones: ZoneRole[]; session_id: number | null; expires_at_unix: number | null }
export interface CompleteSignIn { token: string; session: CurrentSession }
export interface SignInSession { id: number; principal: string; subject: string; role: 'admin' | 'readonly' | null; zones: ZoneRole[]; created_at_unix: number; expires_at_unix: number; current: boolean }

export const getAuthMethods = () => api<{ oidc: { display_name: string } | null }>('/auth/methods');
export async function getCurrentSession(): Promise<CurrentSession> {
  const session = await api<CurrentSession>('/auth/session');
  if (typeof session?.principal !== 'string' || !Array.isArray(session.zones)) throw new Error('unexpected answer to GET /auth/session');
  return session;
}
export const listSessions = () => api<{ items: SignInSession[]; truncated: boolean }>('/auth/sessions');
export const revokeSession = (id: number) => api<void>(`/auth/sessions/${id}?confirm=${id}`, { method: 'DELETE' });

/** Ends the session on the server. The page does not wait for it: the token leaves this tab either way. */
export function endSession(token: string): void {
  void fetch(`${API_ROOT}/auth/session`, { method: 'DELETE', headers: { Authorization: `Bearer ${token}` }, keepalive: true }).catch(() => { /* it expires on its own */ });
}

export function getZoneDnssec(zone: string): Promise<ZoneDnssecResponse> {
  return api<ZoneDnssecResponse>(`${zonePath(zone)}/dnssec`);
}

export function runZoneDnssecAction(
  zone: string,
  action: ZoneDnssecActionKind,
  { keepKeyTag, algorithm }: { keepKeyTag?: number; algorithm?: string } = {},
): Promise<ZoneDnssecActionResponse> {
  const body: { action: ZoneDnssecActionKind; keep_key_tag?: number; algorithm?: string } = { action };
  if (keepKeyTag !== undefined) body.keep_key_tag = keepKeyTag;
  if (algorithm !== undefined) body.algorithm = algorithm;
  return api<ZoneDnssecActionResponse>(`${zonePath(zone)}/dnssec/actions`, {
    method: 'POST',
    body: JSON.stringify(body),
  });
}

export function getZoneTransfers(zone: string): Promise<ZoneTransfersResponse> {
  return api<ZoneTransfersResponse>(`${zonePath(zone)}/transfers`);
}

export function triggerZoneNotify(zone: string): Promise<ZoneNotifyResponse> {
  return api<ZoneNotifyResponse>(`${zonePath(zone)}/transfers/notify`, {
    method: 'POST',
  });
}

export function listSecondaryZones(): Promise<SecondaryZonesResponse> {
  return api<SecondaryZonesResponse>('/secondary-zones');
}

export function refreshSecondaryZone(zone: string): Promise<SecondaryRefreshResponse> {
  return api<SecondaryRefreshResponse>(
    `/secondary-zones/${encodeURIComponent(zone.replace(/\.$/, ''))}/refresh`,
    { method: 'POST' },
  );
}
