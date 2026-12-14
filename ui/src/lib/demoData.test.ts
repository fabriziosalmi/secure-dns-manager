import { describe, expect, it } from 'vitest';
import { demoGet } from './demoData';
import type { DnsRecord, Page, Zone } from './api';

/*
 * A restatement of docs/api.md (Pagination), written independently of the
 * demo code: q is trimmed, blank means no filter, and otherwise matches as a
 * case-insensitive substring where only A-Z fold to a-z; type and class are
 * exact mnemonics after upper-casing; active is true or false. Zones are
 * ordered by name, records by name, type, RDATA and id.
 */
const foldAscii = (text: string) => [...text].map(char => (char >= 'A' && char <= 'Z' ? String.fromCharCode(char.charCodeAt(0) + 32) : char)).join('');
const documentedMatch = (q: string, fields: string[]) => {
  const term = q.trim();
  return term === '' || fields.some(field => foldAscii(field).includes(foldAscii(term)));
};
const byCodeUnit = (left: string, right: string) => (left === right ? 0 : left < right ? -1 : 1);

function readAll<T>(path: string, params: Record<string, string>, limit = 1): T[] {
  const items: T[] = [];
  let cursor: string | null = null;
  do {
    const query = new URLSearchParams({ ...params, limit: String(limit) });
    if (cursor) query.set('cursor', cursor);
    const page: Page<T> = demoGet<Page<T>>(`${path}?${query}`);
    expect(page.items.length).toBeLessThanOrEqual(limit);
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return items;
}

const SEARCHES = ['', '   ', 'EXAMPLE', ' Mail ', 'in', 'IN', 'a', '10 MAIL', '192.0.2', 'cname', 'zzz-no-match', 'git.INTERNAL', 'NODE-0', 'arpa', '_tcp'];
const RECORDS_PATH = '/zones/example.com/records';

describe('the demo applies the API filter and paging rules', () => {
  const allZones = demoGet<Page<Zone>>('/zones?limit=1000').items;
  const allRecords = demoGet<Page<DnsRecord>>(`${RECORDS_PATH}?limit=1000`).items;

  it('returns the documented total order', () => {
    expect(allZones.map(zone => zone.name)).toEqual(allZones.map(zone => zone.name).sort(byCodeUnit));
    const ordered = [...allRecords].sort((left, right) => byCodeUnit(left.name, right.name) || byCodeUnit(left.rtype, right.rtype) || byCodeUnit(left.rdata, right.rdata) || left.id - right.id);
    expect(allRecords).toEqual(ordered);
    expect(allRecords.length).toBeGreaterThan(2);
  });

  it('filters zones like the documented q and active semantics, page by page', () => {
    for (const q of SEARCHES) {
      for (const active of ['', 'true', 'false']) {
        const params: Record<string, string> = { q, ...(active ? { active } : {}) };
        const expected = allZones.filter(zone => documentedMatch(q, [zone.name]) && (active === '' || String(zone.active) === active));
        expect(readAll<Zone>('/zones', params), JSON.stringify(params)).toEqual(expected);
      }
    }
  });

  it('filters records like the documented q, type, class and active semantics, page by page', () => {
    for (const q of SEARCHES) {
      for (const type of ['', 'a', 'MX', 'Cname', 'TXT', 'ns']) {
        for (const recordClass of ['', 'in', 'CH']) {
          for (const active of ['', 'true', 'false']) {
            const params: Record<string, string> = { q, ...(type ? { type } : {}), ...(recordClass ? { class: recordClass } : {}), ...(active ? { active } : {}) };
            const expected = allRecords.filter(record => documentedMatch(q, [record.name, record.rtype, record.rclass, record.rdata])
              && (type === '' || record.rtype === type.toUpperCase())
              && (recordClass === '' || record.rclass === recordClass.toUpperCase())
              && (active === '' || String(record.active) === active));
            expect(readAll<DnsRecord>(RECORDS_PATH, params), JSON.stringify(params)).toEqual(expected);
            expect(readAll<DnsRecord>(RECORDS_PATH, params, 100), JSON.stringify(params)).toEqual(expected);
          }
        }
      }
    }
  });

  /*
   * docs/api.md (Pagination), restated: each sort is a tuple compared
   * left to right, text by code unit (bytewise for this ASCII data), false
   * before true; a leading "-" reverses the whole tuple, so the descending
   * listing is the ascending one read backwards.
   */
  type Key = string | number | boolean;
  const RECORD_TUPLES: Record<string, (record: DnsRecord) => Key[]> = {
    name: record => [record.name, record.rtype, record.rdata, record.id],
    type: record => [record.rtype, record.name, record.rdata, record.id],
    ttl: record => [record.ttl, record.name, record.rtype, record.rdata, record.id],
    active: record => [record.active, record.name, record.rtype, record.rdata, record.id],
  };
  const ZONE_TUPLES: Record<string, (zone: Zone) => Key[]> = {
    name: zone => [zone.name],
    active: zone => [zone.active, zone.name],
  };
  const compareTuples = (left: Key[], right: Key[]) => {
    for (let index = 0; index < left.length; index += 1) {
      const [a, b] = [left[index], right[index]];
      if (a === b) continue;
      if (typeof a === 'string' && typeof b === 'string') return byCodeUnit(a, b);
      return Number(a) < Number(b) ? -1 : 1;
    }
    return 0;
  };
  function documented<T>(items: T[], sort: string, tuples: Record<string, (item: T) => Key[]>): T[] {
    const key = sort.replace(/^-/, '');
    const ascending = [...items].sort((left, right) => compareTuples(tuples[key](left), tuples[key](right)));
    for (let index = 1; index < ascending.length; index += 1) {
      expect(compareTuples(tuples[key](ascending[index - 1]), tuples[key](ascending[index])), `${sort} is not total`).toBe(-1);
    }
    return sort.startsWith('-') ? ascending.reverse() : ascending;
  }
  const RECORD_SORTS = ['name', '-name', 'type', '-type', 'ttl', '-ttl', 'active', '-active'];
  const ZONE_SORTS = ['name', '-name', 'active', '-active'];

  it('lists records and zones in the documented order for every sort, page by page and with a filter', () => {
    const orders = new Set<string>();
    for (const sort of RECORD_SORTS) {
      const expected = documented(allRecords, sort, RECORD_TUPLES);
      for (const limit of [1, 7, 1000]) expect(readAll<DnsRecord>(RECORDS_PATH, { sort }, limit), `${sort} limit ${limit}`).toEqual(expected);
      expect(readAll<DnsRecord>(RECORDS_PATH, { sort, active: 'true' }, 5), `${sort} active`).toEqual(expected.filter(record => record.active));
      orders.add(JSON.stringify(expected.map(record => record.id)));
    }
    // Every sort gives a different order of this fixture, so an ignored sort or direction is caught.
    expect(orders.size).toBe(RECORD_SORTS.length);
    for (const sort of ZONE_SORTS) {
      expect(readAll<Zone>('/zones', { sort }, 1), sort).toEqual(documented(allZones, sort, ZONE_TUPLES));
    }
    expect(readAll<Zone>('/zones', { sort: '-active' }, 1).map(zone => zone.active)).toEqual([true, true, false]);
  });

  it('binds a cursor to its sort and rejects an unknown sort with the field', () => {
    const rejectedWith = (request: string, field: string) => {
      expect(() => demoGet(request), request).toThrow();
      try { demoGet(request); } catch (error) { expect(error).toMatchObject({ status: 400, field }); }
    };
    const first = demoGet<Page<DnsRecord>>(`${RECORDS_PATH}?limit=1&sort=ttl`);
    expect(first.next_cursor).not.toBeNull();
    expect(demoGet<Page<DnsRecord>>(`${RECORDS_PATH}?limit=1&sort=ttl&cursor=${first.next_cursor}`).items).toHaveLength(1);
    for (const other of ['', '&sort=-ttl', '&sort=name']) rejectedWith(`${RECORDS_PATH}?limit=1${other}&cursor=${first.next_cursor}`, 'cursor');
    const zoneFirst = demoGet<Page<Zone>>('/zones?limit=1&sort=-name');
    rejectedWith(`/zones?limit=1&cursor=${zoneFirst.next_cursor}`, 'cursor');
    for (const bad of ['', 'NAME', 'rdata', '--name', '+name', 'name,ttl']) rejectedWith(`${RECORDS_PATH}?sort=${encodeURIComponent(bad)}`, 'sort');
    for (const bad of ['type', 'ttl', '-ttl']) rejectedWith(`/zones?sort=${bad}`, 'sort');
  });

  it('rejects what the server rejects, naming the field', () => {
    const rejected = (request: string, field: string | undefined) => {
      try {
        demoGet(request);
      } catch (error) {
        expect(error).toMatchObject({ status: 400, field });
        return;
      }
      throw new Error(`accepted: ${request}`);
    };
    rejected(`${RECORDS_PATH}?q=caf%C3%A9`, 'q');
    rejected(`${RECORDS_PATH}?q=a%09b`, 'q');
    rejected(`/zones?q=${'a'.repeat(254)}`, 'q');
    rejected(`${RECORDS_PATH}?type=A%3BB`, 'type');
    rejected(`${RECORDS_PATH}?class=`, 'class');
    rejected(`${RECORDS_PATH}?active=yes`, 'active');
    rejected(`${RECORDS_PATH}?limit=0`, 'limit');
    rejected(`${RECORDS_PATH}?limit=1001`, 'limit');
    // An unknown parameter is named, as the server names it (unknown_field).
    rejected('/zones?type=A', 'type');
    expect(demoGet<Page<Zone>>(`/zones?q=${'a'.repeat(253)}`).items).toEqual([]);

    const first = demoGet<Page<DnsRecord>>(`${RECORDS_PATH}?limit=1&type=A`);
    expect(first.next_cursor).not.toBeNull();
    // A cursor is valid only for the same route, zone and filters.
    rejected(`${RECORDS_PATH}?limit=1&cursor=${first.next_cursor}`, 'cursor');
    rejected(`/zones?limit=1&cursor=${first.next_cursor}`, 'cursor');
    rejected(`/zones/internal.example.test/records?limit=1&type=A&cursor=${first.next_cursor}`, 'cursor');
    expect(demoGet<Page<DnsRecord>>(`${RECORDS_PATH}?limit=1&type=A&cursor=${first.next_cursor}`).items).toHaveLength(1);
  });
});
