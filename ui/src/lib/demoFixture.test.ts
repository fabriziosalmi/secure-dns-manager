import { describe, expect, it } from 'vitest';
import { DEMO_FIXTURE, demoGet } from './demoData';
import { TABLE_PAGE_SIZE } from './listQuery';
import { decodeRecordFields, encodeRecordFields, RECORD_CLASSES, RECORD_INPUTS, RECORD_TYPES, type RecordType } from './recordTypes';
import { validateRecordInput } from './recordValidation';
import type { DnsRecord, Page, Zone } from './api';

/*
 * UI-008: the versioned demo fixture holds a representative example zone
 * whose records cover every structured record form of the UI catalog, plus
 * active and inactive states and records every list filter can narrow. That
 * the server accepts each record and stores it unchanged is checked by the
 * Rust test demo_fixture_records_are_valid_and_canonical_for_the_api.
 */
const EXAMPLE_ZONE = 'example.com.';
const exampleRecords = DEMO_FIXTURE.records.filter(record => record.zone === EXAMPLE_ZONE);
const catalog: readonly string[] = RECORD_TYPES;

function readAll<T>(path: string, params: Record<string, string> = {}): T[] {
  const items: T[] = [];
  let cursor: string | null = null;
  do {
    const query = new URLSearchParams({ ...params, limit: String(TABLE_PAGE_SIZE) });
    if (cursor) query.set('cursor', cursor);
    const page: Page<T> = demoGet<Page<T>>(`${path}?${query}`);
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return items;
}

describe('the demo fixture', () => {
  it('is versioned and deterministic', () => {
    expect(DEMO_FIXTURE.schema).toBe('secure-dns-manager.demo-fixture');
    expect(DEMO_FIXTURE.version).toBe(1);
    const ids = DEMO_FIXTURE.records.map(record => record.id);
    expect(new Set(ids).size).toBe(ids.length);
    expect(new Set(DEMO_FIXTURE.zones.map(zone => zone.id)).size).toBe(DEMO_FIXTURE.zones.length);
    // The same answers every time: no clock and no random identifiers.
    for (const path of ['/health', '/capabilities', '/runtime/stats', '/zones', '/zones/example.com', '/zones/example.com/records']) {
      expect(demoGet(path), path).toEqual(demoGet(path));
    }
    expect(demoGet<{ sampled_at_unix_ms: number }>('/runtime/stats').sampled_at_unix_ms).toBe(DEMO_FIXTURE.runtime_stats.sampled_at_unix_ms);
  });

  it('covers every record type of the UI catalog in the example zone, each in its structured form', () => {
    const shownTypes = new Set(readAll<DnsRecord>('/zones/example.com/records').map(record => record.rtype));
    const missing = RECORD_TYPES.filter(type => !shownTypes.has(type));
    expect(missing, 'catalog types missing from the demo zone').toEqual([]);

    for (const record of exampleRecords) {
      const type = record.rtype as RecordType;
      const label = `${record.id} ${record.name} ${record.rtype} ${record.rdata}`;
      const fields = decodeRecordFields(type, record.rdata);
      // Every field the form requires has a value, and the form writes back exactly the stored text.
      for (const field of RECORD_INPUTS[type].fields.filter(item => item.required !== false)) {
        expect(fields[field.key], `${label}: field ${field.key}`).toBeTruthy();
      }
      expect(encodeRecordFields(type, fields), label).toBe(record.rdata);
      expect(validateRecordInput({ type, name: record.name, zone: record.zone, ttl: record.ttl, fields }), label).toBeNull();
    }
  });

  it('holds only catalog types and classes', () => {
    expect(DEMO_FIXTURE.records.filter(record => !catalog.includes(record.rtype)).map(record => record.rtype)).toEqual([]);
    expect(DEMO_FIXTURE.records.filter(record => !(RECORD_CLASSES as readonly string[]).includes(record.rclass))).toEqual([]);
  });

  it('has active and inactive records and zones, and an inactive draft without an active apex NS', () => {
    const zones = readAll<Zone>('/zones');
    expect(zones.some(zone => zone.active)).toBe(true);
    const drafts = zones.filter(zone => !zone.active);
    expect(drafts.length).toBeGreaterThan(0);
    for (const draft of drafts) {
      const apexNs = readAll<DnsRecord>(`/zones/${draft.name}/records`, { type: 'NS', active: 'true' }).filter(record => record.name === draft.name);
      expect(apexNs, `${draft.name} would not show the onboarding checklist`).toEqual([]);
    }
    expect(exampleRecords.some(record => record.active)).toBe(true);
    expect(exampleRecords.some(record => !record.active)).toBe(true);
  });

  it('gives every list filter a non-empty answer, and q, type and active a strict subset', () => {
    const all = readAll<DnsRecord>('/zones/example.com/records');
    // More than one table page, so "Load more" is reachable exactly as against the server.
    expect(all.length).toBeGreaterThan(TABLE_PAGE_SIZE);
    expect(demoGet<Page<DnsRecord>>(`/zones/example.com/records?limit=${TABLE_PAGE_SIZE}`).next_cursor).not.toBeNull();
    const recordFilters: Record<string, string>[] = [{ q: 'mail' }, { q: 'NODE-0' }, { type: 'A' }, { type: 'TXT' }, { active: 'false' }, { active: 'true' }, { q: 'node', active: 'false' }];
    for (const params of recordFilters) {
      const subset = readAll<DnsRecord>('/zones/example.com/records', params);
      expect(subset.length, JSON.stringify(params)).toBeGreaterThan(0);
      expect(subset.length, JSON.stringify(params)).toBeLessThan(all.length);
    }
    // Managed zones are IN only (recordTypes.ts RECORD_CLASSES and the API), so the class filter keeps them all.
    expect(readAll<DnsRecord>('/zones/example.com/records', { class: 'IN' })).toEqual(all);
    expect(readAll<DnsRecord>('/zones/example.com/records', { class: 'CH' })).toEqual([]);

    const zones = readAll<Zone>('/zones');
    const zoneFilters: Record<string, string>[] = [{ q: 'example' }, { active: 'true' }, { active: 'false' }];
    for (const params of zoneFilters) {
      const subset = readAll<Zone>('/zones', params);
      expect(subset.length, JSON.stringify(params)).toBeGreaterThan(0);
      expect(subset.length, JSON.stringify(params)).toBeLessThan(zones.length);
    }
  });
});
