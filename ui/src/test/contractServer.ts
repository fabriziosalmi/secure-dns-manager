import { vi } from 'vitest';
import type { DnsRecord, Zone } from '../lib/api';

/*
 * A stand-in for the management API that keeps its write contract
 * (docs/api.md, MGMT-024; src/api/etag.rs), so a page test cannot pass on a
 * precondition the real server would refuse:
 *
 * - every zone-scoped response (the zone, a records page, one record, a
 *   successful write) carries the zone ETag `"zone-{id}-revision-{rev}"`, and
 *   every zone object carries the same value in `etag`;
 * - a write to an existing zone without If-Match is answered 428, and one
 *   whose If-Match is not exactly the current ETag 412, before anything is
 *   changed; zone creation needs none, and a name that exists is a 409;
 * - every write that changes something advances the revision once; a record
 *   write and a SOA change advance the SOA serial once, as the server does;
 * - a record cursor names the revision of its first page, and a cursor of an
 *   older revision is answered 412 (listing_changed);
 * - `changeElsewhere` is another writer (the CLI, MCP or another tab): it
 *   changes the data and advances the revision, so a write pinned to the
 *   version before it fails with 412.
 *
 * Rules beyond preconditions (activation needs an apex NS, record conflicts,
 * validation) are the test's own: `respond` sees each request after the
 * token and the precondition were checked, and answers it instead when it
 * returns a reply.
 */

export type ContractReply = { status?: number; data?: unknown; etag?: string | null };

export interface ContractCall {
  method: string;
  path: string;
  params: Record<string, string>;
  token: string | null;
  ifMatch: string | null;
  body: unknown;
  status: number;
}

export interface ContractRequest {
  method: string;
  path: string;
  params: Record<string, string>;
  token: string | null;
  ifMatch: string | null;
  body: unknown;
  /** The zone the path names, as stored before this request, if it exists. */
  zone: Zone | null;
  /** The record id the path names, if any. */
  recordId: number | null;
}

export interface ContractOptions {
  zones?: Zone[];
  records?: DnsRecord[];
  /** The only bearer token the server accepts; any other is answered 401. Omit to accept any. */
  token?: string | (() => string);
  /** Records per page, whatever `limit` asks for (to test cursors with few records). */
  pageSize?: number;
  respond?: (request: ContractRequest, server: ContractServer) => ContractReply | undefined;
}

export interface RecordChange { id: number; changes: Partial<DnsRecord> }

export interface ContractServer {
  /** Every request, in order, with the status it was answered with. */
  calls: ContractCall[];
  writes(): ContractCall[];
  zone(name?: string): Zone;
  etag(name?: string): string;
  records(name?: string): DnsRecord[];
  record(id: number): DnsRecord | undefined;
  /** Cursors issued, in order. */
  issuedCursors: string[];
  /** Another writer changes the zone (one revision, and one serial when SOA data or a record changes). */
  changeElsewhere(change: { zone?: Partial<Zone>; record?: RecordChange; addRecord?: Omit<DnsRecord, 'id' | 'zone_id'>; deleteRecord?: number }, name?: string): void;
  fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response>;
  /** Installs `fetch` as the global fetch (vi.unstubAllGlobals removes it). */
  install(): ContractServer;
}

export const zoneEtag = (id: number, revision: number) => `"zone-${id}-revision-${revision}"`;

const API = '/api/v1';
const SOA_FIELDS = ['soa_mname', 'soa_rname', 'soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'soa_ttl'] as const;
const RECORD_FIELDS = ['name', 'rtype', 'rclass', 'ttl', 'rdata', 'active'] as const;
const canonical = (name: string) => `${decodeURIComponent(name).replace(/\.$/, '').toLowerCase()}.`;

export function contractServer(options: ContractOptions = {}): ContractServer {
  const zones: Zone[] = (options.zones ?? []).map(zone => ({ ...zone }));
  let records: DnsRecord[] = (options.records ?? []).map(record => ({ ...record }));
  let nextRecordId = Math.max(0, ...records.map(record => record.id)) + 1;
  let nextZoneId = Math.max(0, ...zones.map(zone => zone.id)) + 1;
  const calls: ContractCall[] = [];
  const issuedCursors: string[] = [];

  const find = (name: string) => zones.find(zone => zone.name.toLowerCase() === canonical(name));
  const view = (zone: Zone): Zone => ({ ...zone, etag: zoneEtag(zone.id, zone.revision) });
  const only = (name?: string) => {
    const zone = name === undefined ? zones[0] : find(name);
    if (!zone) throw new Error(`contractServer: no zone ${name ?? '(first)'}`);
    return zone;
  };
  const zoneRecords = (zone: Zone) => records.filter(record => record.zone_id === zone.id);
  /** One committed change: the next revision, and the next serial when the zone's served data changed. */
  const commit = (zone: Zone, serial: boolean) => {
    zone.revision += 1;
    if (serial) zone.soa_serial += 1;
  };

  const server: ContractServer = {
    calls,
    writes: () => calls.filter(call => call.method !== 'GET'),
    zone: name => view(only(name)),
    etag: name => { const zone = only(name); return zoneEtag(zone.id, zone.revision); },
    records: name => zoneRecords(only(name)).map(record => ({ ...record })),
    record: id => { const record = records.find(item => item.id === id); return record && { ...record }; },
    issuedCursors,
    changeElsewhere(change, name) {
      const zone = only(name);
      let serial = false;
      if (change.zone) {
        serial = SOA_FIELDS.some(key => change.zone![key] !== undefined && change.zone![key] !== zone[key]);
        Object.assign(zone, change.zone);
      }
      if (change.record) {
        records = records.map(record => record.id === change.record!.id ? { ...record, ...change.record!.changes } : record);
        serial = true;
      }
      if (change.addRecord) { records.push({ ...change.addRecord, id: nextRecordId++, zone_id: zone.id }); serial = true; }
      if (change.deleteRecord !== undefined) { records = records.filter(record => record.id !== change.deleteRecord); serial = true; }
      commit(zone, serial);
    },
    async fetch(input, init) {
      const url = new URL(input.toString(), 'http://localhost');
      const method = (init?.method ?? 'GET').toUpperCase();
      const headers = new Headers(init?.headers);
      const body = init?.body === undefined || init.body === null ? undefined : JSON.parse(String(init.body));
      const call: ContractCall = { method, path: url.pathname, params: Object.fromEntries(url.searchParams), token: headers.get('Authorization'), ifMatch: headers.get('If-Match'), body, status: 0 };
      calls.push(call);
      const reply = handle(call);
      call.status = reply.status ?? 200;
      const responseHeaders: Record<string, string> = { 'Content-Type': 'application/json' };
      if (reply.etag) responseHeaders.ETag = reply.etag;
      return new Response(call.status === 204 ? null : JSON.stringify(reply.data ?? {}), { status: call.status, headers: responseHeaders });
    },
    install() {
      vi.stubGlobal('fetch', vi.fn((input: RequestInfo | URL, init?: RequestInit) => server.fetch(input, init)));
      return server;
    },
  };

  function handle(call: ContractCall): ContractReply {
    const accepted = typeof options.token === 'function' ? options.token() : options.token;
    if (accepted !== undefined && call.token !== `Bearer ${accepted}`) return { status: 401, data: { error: 'missing or invalid bearer token' } };
    if (!call.path.startsWith(`${API}/`)) throw new Error(`contractServer: unexpected request ${call.method} ${call.path}`);
    const route = call.path.slice(API.length);
    const match = route.match(/^\/zones\/([^/]+)(\/records(?:\/(\d+))?)?$/);
    const zone = match ? find(match[1]) ?? null : null;
    const recordId = match?.[3] ? Number(match[3]) : null;
    const request: ContractRequest = { ...call, zone: zone && view(zone), recordId };
    const write = call.method !== 'GET';

    if (match && !zone) return options.respond?.(request, server) ?? { status: 404, data: { error: 'zone not found', code: 'zone_not_found' } };
    if (match && zone && write) {
      if (!call.ifMatch) return { status: 428, data: { error: 'If-Match with the current zone ETag is required', code: 'precondition_required', params: { header: 'If-Match' } } };
      if (call.ifMatch !== zoneEtag(zone.id, zone.revision)) return { status: 412, data: { error: 'zone ETag is stale; read the zone again before retrying', code: 'precondition_failed', params: { header: 'If-Match' } } };
    }
    const custom = options.respond?.(request, server);
    if (custom) return { etag: zone && !write ? zoneEtag(zone.id, zone.revision) : undefined, ...custom };

    if (route === '/health') return { data: { status: 'ok', process: 'ok', database: 'ok', warnings: [] } };
    if (route === '/zones' && call.method === 'GET') return { data: { items: zones.map(view), next_cursor: null } };
    if (route === '/zones' && call.method === 'POST') {
      const input = call.body as Partial<Zone>;
      if (find(input.name ?? '')) return { status: 409, data: { error: 'zone already exists', code: 'zone_exists', field: 'name' } };
      const created: Zone = {
        id: nextZoneId++, name: canonical(input.name ?? ''), soa_mname: input.soa_mname ?? '', soa_rname: input.soa_rname ?? '', soa_serial: input.soa_serial ?? 1,
        soa_refresh: input.soa_refresh ?? 3600, soa_retry: input.soa_retry ?? 900, soa_expire: input.soa_expire ?? 604800, soa_minimum: input.soa_minimum ?? 300,
        soa_ttl: input.soa_ttl ?? 3600, active: Boolean(input.active), revision: 1, etag: '',
      };
      zones.push(created);
      return { status: 201, data: view(created), etag: zoneEtag(created.id, created.revision) };
    }
    if (!match || !zone) throw new Error(`contractServer: unexpected request ${call.method} ${call.path}`);
    const reply = (status: number, data?: unknown): ContractReply => ({ status, data, etag: zoneEtag(zone.id, zone.revision) });

    if (!match[2]) {
      if (call.method === 'GET') return reply(200, view(zone));
      if (call.method === 'PATCH') {
        const input = call.body as Partial<Zone>;
        const soaChanged = SOA_FIELDS.some(key => input[key] !== undefined && input[key] !== zone[key]);
        const activeChanged = input.active !== undefined && input.active !== zone.active;
        const serialSet = input.soa_serial !== undefined && input.soa_serial !== zone.soa_serial;
        if (!soaChanged && !activeChanged && !serialSet) return reply(200, view(zone));
        for (const key of [...SOA_FIELDS, 'active'] as const) if (input[key] !== undefined) Object.assign(zone, { [key]: input[key] });
        zone.revision += 1;
        if (serialSet) zone.soa_serial = input.soa_serial!;
        else if (soaChanged) zone.soa_serial += 1;
        return reply(200, view(zone));
      }
      if (call.method === 'DELETE') {
        const confirm = call.params.confirm;
        if (!confirm || confirm.trim() === '') {
          return { status: 428, data: { error: 'exact-target confirmation is required for delete', code: 'confirmation_required', field: 'confirm' } };
        }
        if (confirm.trim().replace(/\.$/, '') !== zone.name.replace(/\.$/, '')) {
          return { status: 400, data: { error: 'confirmation does not match the target zone', code: 'confirmation_mismatch', field: 'confirm' } };
        }
        const etag = zoneEtag(zone.id, zone.revision);
        zones.splice(zones.indexOf(zone), 1);
        records = records.filter(record => record.zone_id !== zone.id);
        return { status: 204, etag };
      }
    }
    if (match[2] && recordId === null) {
      if (call.method === 'GET') {
        const { type, class: rclass, active, q, cursor, limit } = call.params;
        const size = options.pageSize ?? Number(limit ?? 100);
        let page = 1;
        if (cursor) {
          const parsed = cursor.match(/^rev(\d+)-p(\d+)$/);
          if (!parsed) return { status: 400, data: { error: 'invalid cursor', code: 'invalid_cursor', field: 'cursor' } };
          if (Number(parsed[1]) !== zone.revision) return { status: 412, data: { error: 'zone changed since the first page; start the listing again', code: 'listing_changed' } };
          page = Number(parsed[2]);
        }
        const needle = q?.trim().toLowerCase();
        const matching = zoneRecords(zone).filter(record => (!type || record.rtype.toUpperCase() === type.toUpperCase())
          && (!rclass || record.rclass.toUpperCase() === rclass.toUpperCase())
          && (active === undefined || String(record.active) === active)
          && (!needle || record.name.toLowerCase().includes(needle) || record.rdata.toLowerCase().includes(needle)));
        const items = matching.slice((page - 1) * size, page * size);
        const next = matching.length > page * size ? `rev${zone.revision}-p${page + 1}` : null;
        if (next) issuedCursors.push(next);
        return reply(200, { items, next_cursor: next });
      }
      if (call.method === 'POST') {
        const input = call.body as DnsRecord;
        const created: DnsRecord = { id: nextRecordId++, zone_id: zone.id, name: input.name, rtype: input.rtype, rclass: input.rclass, ttl: input.ttl, rdata: input.rdata, active: input.active };
        records.push(created);
        commit(zone, true);
        return reply(201, created);
      }
    }
    if (recordId !== null) {
      const current = records.find(record => record.id === recordId && record.zone_id === zone.id);
      if (!current) return { status: 404, data: { error: 'record not found', code: 'record_not_found' } };
      if (call.method === 'GET') return reply(200, current);
      if (call.method === 'PUT') {
        const input = call.body as Partial<DnsRecord>;
        const updated = { ...current, ...Object.fromEntries(RECORD_FIELDS.filter(key => input[key] !== undefined).map(key => [key, input[key]])) };
        if (RECORD_FIELDS.every(key => updated[key] === current[key])) return reply(200, current);
        records = records.map(record => record.id === recordId ? updated : record);
        commit(zone, true);
        return reply(200, updated);
      }
      if (call.method === 'DELETE') {
        const confirm = call.params.confirm;
        if (!confirm || confirm.trim() === '') {
          return { status: 428, data: { error: 'exact-target confirmation is required for delete', code: 'confirmation_required', field: 'confirm' } };
        }
        if (confirm.trim() !== String(recordId)) {
          return { status: 400, data: { error: 'confirmation does not match the target record id', code: 'confirmation_mismatch', field: 'confirm' } };
        }
        records = records.filter(record => record.id !== recordId);
        commit(zone, true);
        return { status: 204, etag: zoneEtag(zone.id, zone.revision) };
      }
    }
    throw new Error(`contractServer: unexpected request ${call.method} ${call.path}`);
  }

  return server;
}
