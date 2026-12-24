import { ApiError, type ApiCapabilities, type ApiHealth, type DnsRecord, type RuntimeStats, type Zone } from './api';
import { activeFilter, mnemonic, RECORD_ORDERS, recordMatches, searchTerm, sortOrder, ZONE_ORDERS, zoneMatches } from './listSemantics';
import fixtureDocument from './demo-fixture.json';

/**
 * The read-only demo (UI-008) answers every request from one versioned
 * fixture bundled with the UI, never from a server, and never writes. The
 * fixture holds only data the API itself accepts and stores unchanged: the
 * Rust test demo_fixture_records_are_valid_and_canonical_for_the_api
 * (src/api/imports/demo_fixture.rs) runs each zone and record through the
 * API's own validation.
 */
export const DEMO_FIXTURE_SCHEMA = 'secure-dns-manager.demo-fixture';
export const DEMO_FIXTURE_VERSION = 1;

export type DemoFixtureZone = Omit<Zone, 'etag'>;
export type DemoFixtureRecord = Omit<DnsRecord, 'zone_id'> & { zone: string };
export interface DemoFixture {
  schema: typeof DEMO_FIXTURE_SCHEMA;
  version: typeof DEMO_FIXTURE_VERSION;
  health: ApiHealth;
  capabilities: ApiCapabilities;
  runtime_stats: RuntimeStats;
  zones: DemoFixtureZone[];
  records: DemoFixtureRecord[];
}

function readFixture(document: { schema?: unknown; version?: unknown }): DemoFixture {
  if (document.schema !== DEMO_FIXTURE_SCHEMA || document.version !== DEMO_FIXTURE_VERSION) {
    throw new Error(`the demo fixture must be ${DEMO_FIXTURE_SCHEMA} version ${DEMO_FIXTURE_VERSION}`);
  }
  return document as DemoFixture;
}

export const DEMO_FIXTURE: DemoFixture = readFixture(fixtureDocument);

/** The text src/security/acl.rs reports for recursion open to every IPv4 source. */
export const DEMO_HEALTH_WARNING = DEMO_FIXTURE.health.warnings[0];

// A zone carries the ETag the server sends for it (src/api/etag.rs).
const zones: Zone[] = DEMO_FIXTURE.zones.map(zone => ({ ...zone, etag: `"zone-${zone.id}-revision-${zone.revision}"` }));
const zoneIds = new Map(zones.map(zone => [zone.name, zone.id]));
const records: DnsRecord[] = DEMO_FIXTURE.records.map(({ zone, ...record }) => {
  const zoneId = zoneIds.get(zone);
  if (zoneId === undefined) throw new Error(`demo record ${record.id} names unknown zone ${zone}`);
  return { ...record, zone_id: zoneId };
});

/*
 * The demo answers list requests with the rules of src/api/pagination.rs,
 * restated once in lib/listSemantics (q, type, class, active and sort, and
 * each sort's total order), so filters and "Load more" behave as they do
 * against the server. Here: limit is 1 to 1000, default 100; unknown
 * parameters are 400; a cursor is valid only for the same route, zone, sort
 * and filters.
 */
const DEFAULT_LIMIT = 100;
const MAX_LIMIT = 1000;

/** The server's 400 for a list parameter, with its code and params (docs/api.md, Errors). */
function badRequest(field: string, code: string, message: string, params?: Record<string, unknown>): ApiError {
  return new ApiError(message, 400, field, { error: message, code, field, ...(params ? { params } : {}) });
}

function pageSize(raw: string | null): number {
  if (raw === null) return DEFAULT_LIMIT;
  const limit = /^\d+$/.test(raw) ? Number(raw) : NaN;
  if (!(limit >= 1 && limit <= MAX_LIMIT)) throw badRequest('limit', 'value_out_of_range', `limit must be between 1 and ${MAX_LIMIT}`, { min: 1, max: MAX_LIMIT });
  return limit;
}

/** One page of `items` (already filtered and ordered) after the cursor's position. */
function page<T>(items: T[], query: URLSearchParams, scope: string, idOf: (item: T) => number) {
  const limit = pageSize(query.get('limit'));
  let start = 0;
  const cursor = query.get('cursor');
  if (cursor !== null) {
    let decoded: { scope?: string; after?: number } = {};
    try { decoded = JSON.parse(atob(cursor)); } catch { /* invalid below */ }
    const index = decoded.scope === scope ? items.findIndex(item => idOf(item) === decoded.after) : -1;
    if (index < 0) throw badRequest('cursor', 'invalid_cursor', 'cursor is not valid for this collection and filters; start the listing again');
    start = index + 1;
  }
  const slice = items.slice(start, start + limit);
  const more = start + limit < items.length;
  return { items: slice, next_cursor: more ? btoa(JSON.stringify({ scope, after: idOf(slice[slice.length - 1]) })) : null };
}

function rejectUnknown(query: URLSearchParams, allowed: readonly string[]) {
  const allowedSet = new Set(allowed);
  for (const key of query.keys()) if (!allowedSet.has(key)) throw badRequest(key, 'unknown_field', `unknown query parameter: ${key}`);
}

function listZones(query: URLSearchParams) {
  rejectUnknown(query, ['limit', 'cursor', 'q', 'active', 'sort']);
  const q = searchTerm(query.get('q'));
  const active = activeFilter(query.get('active'));
  const { sort, comparator } = sortOrder(query.get('sort'), ZONE_ORDERS);
  const items = zones.filter(zone => zoneMatches(zone, q, active)).sort(comparator);
  return page(items, query, JSON.stringify(['zones', sort, q, active]), zone => zone.id);
}

function listRecords(zone: Zone, query: URLSearchParams) {
  rejectUnknown(query, ['limit', 'cursor', 'q', 'type', 'class', 'active', 'sort']);
  const q = searchTerm(query.get('q'));
  const rtype = mnemonic('type', query.get('type'));
  const rclass = mnemonic('class', query.get('class'));
  const active = activeFilter(query.get('active'));
  const { sort, comparator } = sortOrder(query.get('sort'), RECORD_ORDERS);
  const items = records.filter(record => record.zone_id === zone.id && recordMatches(record, { q, rtype, rclass, active })).sort(comparator);
  return page(items, query, JSON.stringify(['records', zone.id, sort, q, rtype, rclass, active]), record => record.id);
}

export function demoGet<T>(request: string): T {
  const [path, search = ''] = request.split('?');
  const query = new URLSearchParams(search);
  // The shapes of src/api/health.rs (with the warning an open IPv4 recursion
  // ACL produces), capabilities.rs and runtime.rs. The runtime sample has a
  // fixed time: the demo is deterministic and never claims a live reading.
  if (path === '/health') return structuredClone(DEMO_FIXTURE.health) as T;
  if (path === '/capabilities') return structuredClone(DEMO_FIXTURE.capabilities) as T;
  if (path === '/runtime/stats') return structuredClone(DEMO_FIXTURE.runtime_stats) as T;
  if (path === '/stats') {
    const activeZones = zones.filter(z => z.active).length;
    const activeRecords = records.filter(r => r.active).length;
    return {
      ...structuredClone(DEMO_FIXTURE.runtime_stats),
      zones: {
        total_zones: zones.length,
        active_zones: activeZones,
        inactive_zones: zones.length - activeZones,
        total_records: records.length,
        active_records: activeRecords,
      },
      queries: {
        total: 0,
        by_transport: { udp: 0, tcp: 0, dot: 0 },
        by_rcode: { NOERROR: 0, FORMERR: 0, SERVFAIL: 0, NXDOMAIN: 0, NOTIMP: 0, REFUSED: 0, BADVERS: 0, OTHER: 0 },
        by_path: { authoritative: 0, cache_hit: 0, recursive: 0, rpz: 0, refused_acl: 0, rate_limited: 0, rrl_dropped: 0, rrl_slipped: 0, malformed: 0 },
      },
    } as T;
  }
  if (path === '/audit') {
    rejectUnknown(query, ['limit', 'cursor', 'zone', 'actor', 'action']);
    pageSize(query.get('limit'));
    return { items: [], next_cursor: null } as T;
  }
  if (path === '/jobs') {
    rejectUnknown(query, ['state', 'limit']);
    pageSize(query.get('limit'));
    return { items: [], retention_days: 7 } as T;
  }
  if (/^\/jobs\/job_[0-9a-f]{32}$/.test(path)) {
    throw new ApiError('job not found', 404, undefined, undefined, { code: 'job_not_found' });
  }
  if (path === '/settings') {
    return {
      schema_version: 1,
      revision: 1,
      etag: '"settings-revision-1"',
      precedence: ['env', 'database', 'config_file', 'default'],
      items: [
        {
          key: 'cache.max_ttl',
          category: 'cache',
          value_type: 'integer',
          units: 'seconds',
          min: 60,
          max: 604800,
          default_value: 86400,
          effective_value: 86400,
          effective_source: 'default',
          mutability: 'runtime',
          reload_behavior: 'immediate',
          is_secret: false,
          configured: true,
          updated_at: null,
          description: 'Upper TTL ceiling applied to cached positive DNS answers.',
        },
        {
          key: 'security.rate_limit',
          category: 'security',
          value_type: 'integer',
          units: 'queries_per_second',
          min: 0,
          max: 1000000,
          default_value: 0,
          effective_value: 0,
          effective_source: 'default',
          mutability: 'runtime',
          reload_behavior: 'immediate',
          is_secret: false,
          configured: true,
          updated_at: null,
          description: 'Per-source token-bucket query rate limit; 0 disables rate limiting.',
        },
        {
          key: 'notifications.webhook_secret',
          category: 'secrets',
          value_type: 'secret',
          units: null,
          min: null,
          max: null,
          default_value: null,
          effective_value: null,
          effective_source: 'default',
          mutability: 'runtime',
          reload_behavior: 'immediate',
          is_secret: true,
          configured: false,
          updated_at: null,
          description: 'HMAC signing secret for outbound operator webhook notifications.',
        },
      ],
    } as T;
  }
  if (path === '/forward-zones') {
    return {
      revision: 2,
      applied_revision: 2,
      etag: '"forward-zones-revision-2"',
      resolver_enabled: true,
      items: [
        { name: 'corp.example.', transport: 'plain', forwarders: ['192.0.2.10:53', '192.0.2.11:53'].map(address => ({ address, server_name: null, path: null, custom_ca: false })), dnssec: false, source: 'database', overrides_config_file: false, updated_at: '2026-01-01T00:00:00.000000Z' },
        { name: 'partner.example.', transport: 'dot', forwarders: [{ address: '198.51.100.53:853', server_name: 'dns.partner.example', path: null, custom_ca: false }], dnssec: true, source: 'config_file', overrides_config_file: false, updated_at: null },
      ],
    } as T;
  }
  if (path === '/zones') return listZones(query) as T;
  const match = path.match(/^\/zones\/([^/]+)(\/records|\/stats)?$/);
  if (!match) throw new ApiError('no demo resource has this path', 404, undefined, undefined, { code: 'route_not_found' });
  const name = decodeURIComponent(match[1]).replace(/\.$/, '') + '.';
  const zone = zones.find(item => item.name.toLowerCase() === name.toLowerCase());
  if (!zone) throw new ApiError('zone not found', 404, undefined, undefined, { code: 'zone_not_found' });
  if (match[2] === '/records') return listRecords(zone, query) as T;
  if (match[2] === '/stats') {
    const zoneRecords = records.filter(r => r.zone_id === zone.id);
    const activeCount = zoneRecords.filter(r => r.active).length;
    const recordsByType: Record<string, number> = {};
    for (const r of zoneRecords) recordsByType[r.rtype] = (recordsByType[r.rtype] ?? 0) + 1;
    return {
      schema_version: 1,
      zone: zone.name,
      active: zone.active,
      revision: zone.revision,
      soa_serial: zone.soa_serial,
      total_records: zoneRecords.length,
      active_records: activeCount,
      inactive_records: zoneRecords.length - activeCount,
      records_by_type: recordsByType,
      queries: { total: 0, noerror: 0, nxdomain: 0, nodata: 0 },
      boot_id: DEMO_FIXTURE.runtime_stats.boot_id,
      started_at_unix_ms: DEMO_FIXTURE.runtime_stats.started_at_unix_ms,
      sampled_at_unix_ms: DEMO_FIXTURE.runtime_stats.sampled_at_unix_ms,
    } as T;
  }
  return zone as T;
}
