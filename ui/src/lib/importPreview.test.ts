import { describe, expect, it } from 'vitest';
import { filterPreview, previewRows, type ImportRecord, type RecordChange } from './importPreview';

/*
 * The import preview table filters and orders the server's preview with the
 * record listing's semantics (UI-007). This restates docs/api.md
 * (Pagination) independently of lib/listSemantics, as demoData.test.ts does:
 * q is trimmed, blank is no filter, and otherwise matches name, type, class
 * or RDATA as a substring where only A-Z fold to a-z (no Unicode case rule);
 * type is exact after upper-casing; active is true or false. Each sort is a
 * tuple compared left to right, text by code unit, false before true, with
 * name, type, RDATA and id breaking ties (a preview change has no id; its
 * position in the server's preview stands in for it); "-" reverses the tuple.
 */
const foldAscii = (text: string) => [...text].map(char => (char >= 'A' && char <= 'Z' ? String.fromCharCode(char.charCodeAt(0) + 32) : char)).join('');
const byCodeUnit = (left: string, right: string) => (left === right ? 0 : left < right ? -1 : 1);

const record = (name: string, rtype: string, rdata: string, ttl: number, active: boolean): ImportRecord => ({ name, rtype, rclass: 'IN', ttl, rdata, active });
// The server's preview order: name, type, class, RDATA wire form. It differs from the listing's text order on
// "192.0.2.9" / "192.0.2.10" (wire 9 < 10, text "10" < "9"), so a default that kept the preview order is caught.
const CHANGES: RecordChange[] = [
  { action: 'create', before: null, after: record('Mail.example.test.', 'MX', '10 mx.example.test.', 300, true) },
  { action: 'create', before: null, after: record('_sip._tcp.example.test.', 'SRV', '10 5 5060 sip.example.test.', 60, false) },
  { action: 'update', before: record('a.example.test.', 'A', '192.0.2.9', 300, true), after: record('a.example.test.', 'A', '192.0.2.9', 60, false) },
  { action: 'create', before: null, after: record('a.example.test.', 'A', '192.0.2.10', 300, true) },
  { action: 'create', before: null, after: record('a.example.test.', 'TXT', '"Kelvin sign"', 3600, true) },
  { action: 'delete', before: record('b.example.test.', 'TXT', '"İstanbul office"', 300, false), after: null },
  { action: 'create', before: null, after: record('b.example.test.', 'AAAA', '2001:db8::1', 60, true) },
  { action: 'create', before: null, after: record('B.example.test.', 'A', '192.0.2.20', 900, true) },
  { action: 'delete', before: record('zz.example.test.', 'CNAME', 'a.example.test.', 300, true), after: null },
  { action: 'create', before: null, after: record('0.example.test.', 'A', '192.0.2.30', 60, false) },
];

type Key = string | number | boolean;
const TUPLES: Record<string, (change: RecordChange, position: number) => Key[]> = {
  name: (change, position) => { const r = change.after ?? change.before!; return [r.name, r.rtype, r.rdata, position]; },
  type: (change, position) => { const r = change.after ?? change.before!; return [r.rtype, r.name, r.rdata, position]; },
  ttl: (change, position) => { const r = change.after ?? change.before!; return [r.ttl, r.name, r.rtype, r.rdata, position]; },
  active: (change, position) => { const r = change.after ?? change.before!; return [r.active, r.name, r.rtype, r.rdata, position]; },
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
function documented(q: string, type: string, active: string, sort: string): number[] {
  const term = q.trim();
  const positions = CHANGES.map((change, position) => ({ change, position })).filter(({ change }) => {
    const r = change.after ?? change.before!;
    return (term === '' || [r.name, r.rtype, r.rclass, r.rdata].some(field => foldAscii(field).includes(foldAscii(term))))
      && (type === '' || r.rtype === type.toUpperCase())
      && (active === '' || String(r.active) === active);
  });
  const key = (sort || 'name').replace(/^-/, '');
  positions.sort((left, right) => compareTuples(TUPLES[key](left.change, left.position), TUPLES[key](right.change, right.position)));
  if (sort.startsWith('-')) positions.reverse();
  return positions.map(({ position }) => position);
}

const SEARCHES = ['', '  ', 'EXAMPLE', ' a.Example ', 'in', 'IN', 'k', 'i', 'kelvin', '192.0.2.1', '_TCP', 'mx', 'zzz-no-match', 'office'];
const SORTS = ['', '-name', 'type', '-type', 'ttl', '-ttl', 'active', '-active'];

describe('the import preview applies the record listing semantics to the server preview', () => {
  const rows = previewRows(CHANGES);

  it('filters and orders exactly as the documented list semantics, for every combination', () => {
    for (const q of SEARCHES) {
      for (const type of ['', 'a', 'TXT', 'Srv', 'cname']) {
        for (const active of ['', 'true', 'false']) {
          for (const sort of SORTS) {
            const shown = filterPreview(rows, { q, type, active, sort }).map(row => row.id);
            expect(shown, JSON.stringify({ q, type, active, sort })).toEqual(documented(q, type, active, sort));
          }
        }
      }
    }
  });

  it('is discriminating: Unicode lower-casing, the preview order, and other tie-breakers give different answers on this data', () => {
    // JS toLowerCase folds the Kelvin sign to "k" and the dotted capital I to "i̇": the server does not.
    expect(filterPreview(rows, { q: 'k', type: '', active: '', sort: '' }).some(row => row.rdata.includes('K'))).toBe(false);
    expect(CHANGES.some(change => (change.after ?? change.before!).rdata.toLowerCase().includes('kelvin'))).toBe(true);
    expect(documented('kelvin', '', '', '')).toEqual([]);
    // Name order is bytewise ("0" < "B" < "M" < "_" < "a"), and 192.0.2.10 comes before 192.0.2.9 as text.
    expect(filterPreview(rows, { q: '', type: '', active: '', sort: '' }).map(row => row.id)).toEqual([9, 7, 0, 1, 3, 2, 4, 6, 5, 8]);
    // Ties on TTL are broken by name, type and RDATA, not by the preview position.
    const byTtl = filterPreview(rows, { q: '', type: '', active: '', sort: 'ttl' }).map(row => row.id);
    expect(byTtl).toEqual([9, 1, 2, 6, 0, 3, 5, 8, 7, 4]);
  });

  it('refuses a search the server refuses, with its message and field', () => {
    for (const q of ['café', 'a\tb', 'a'.repeat(254)]) {
      expect(() => filterPreview(rows, { q, type: '', active: '', sort: '' }), q).toThrow('q must be printable ASCII of at most 253 characters');
    }
    expect(filterPreview(rows, { q: 'a'.repeat(253), type: '', active: '', sort: '' })).toEqual([]);
  });
});
