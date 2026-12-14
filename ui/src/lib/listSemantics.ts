import { ApiError } from './errors';
import { trimSearch } from './listQuery';

/*
 * The list rules of src/api/pagination.rs, restated once for the UI. The
 * demo answers its list requests with them (lib/demoData), and the import
 * preview filters and orders the document the server already returned with
 * them (pages/Import), so both behave exactly as the server's own listing:
 * - q: trimmed; blank means no filter; otherwise printable ASCII of at most
 *   253 characters (400 with field "q"), matched as an ASCII-only
 *   case-insensitive substring (Postgres lower() under COLLATE "C"): only A-Z
 *   fold, so no JS toLowerCase or locale rule ever widens a match;
 * - type, class: an alphanumeric mnemonic of at most 16 characters, matched
 *   exactly after ASCII upper-casing;
 * - active: true or false;
 * - sort: one of the keys below, or "-" and a key for descending; default
 *   name; anything else is 400 with field "sort".
 * Each sort is the server's total order (compared by code unit, as
 * COLLATE "C" compares bytes; false before true): zones by (name) or
 * (active, name); records by (name, type, RDATA, id), (type, name, RDATA,
 * id), (TTL, name, type, RDATA, id) or (active, name, type, RDATA, id).
 * Descending reverses every component.
 */
export const MAX_SEARCH = 253;

export const asciiLower = (value: string) => value.replace(/[A-Z]/g, letter => letter.toLowerCase());
export const asciiUpper = (value: string) => value.replace(/[a-z]/g, letter => letter.toUpperCase());
const compare = (left: string, right: string) => (left < right ? -1 : left > right ? 1 : 0);
const compareNumber = (left: number, right: number) => left - right;
const compareBool = (left: boolean, right: boolean) => Number(left) - Number(right);

export type Comparator<T> = (left: T, right: T) => number;

/** What a record sort reads. `id` is the last tie-breaker: the record id, or a stand-in with the same role. */
export interface SortableRecord { id: number; name: string; rtype: string; rdata: string; ttl: number; active: boolean }
/** What a record filter reads. */
export interface FilterableRecord { name: string; rtype: string; rclass: string; rdata: string; active: boolean }
export interface SortableZone { name: string; active: boolean }

const byName: Comparator<SortableRecord> = (left, right) => compare(left.name, right.name);
const byType: Comparator<SortableRecord> = (left, right) => compare(left.rtype, right.rtype);
const byRdata: Comparator<SortableRecord> = (left, right) => compare(left.rdata, right.rdata);
const byId: Comparator<SortableRecord> = (left, right) => compareNumber(left.id, right.id);
const chain = <T>(...comparators: Comparator<T>[]): Comparator<T> => (left, right) => {
  for (const comparator of comparators) {
    const order = comparator(left, right);
    if (order !== 0) return order;
  }
  return 0;
};
export const ZONE_ORDERS: Record<string, Comparator<SortableZone>> = {
  name: (left, right) => compare(left.name, right.name),
  active: chain<SortableZone>((left, right) => compareBool(left.active, right.active), (left, right) => compare(left.name, right.name)),
};
export const RECORD_ORDERS: Record<string, Comparator<SortableRecord>> = {
  name: chain(byName, byType, byRdata, byId),
  type: chain(byType, byName, byRdata, byId),
  ttl: chain((left, right) => compareNumber(left.ttl, right.ttl), byName, byType, byRdata, byId),
  active: chain((left, right) => compareBool(left.active, right.active), byName, byType, byRdata, byId),
};

/** The server's 400 for a list parameter, with its code and params (docs/api.md, Errors). */
function badRequest(field: string, code: string, message: string, params?: Record<string, unknown>): ApiError {
  return new ApiError(message, 400, field, { error: message, code, field, ...(params ? { params } : {}) });
}

/** The comparator for a `sort` value (null, no parameter, is the default: name); a leading "-" reverses the whole order. */
export function sortOrder<T>(raw: string | null, orders: Record<string, Comparator<T>>): { sort: string; comparator: Comparator<T> } {
  const sort = raw ?? 'name';
  const descending = sort.startsWith('-');
  const key = descending ? sort.slice(1) : sort;
  if (!Object.hasOwn(orders, key)) {
    const allowed = Object.keys(orders).flatMap(name => [name, `-${name}`]);
    throw badRequest('sort', 'invalid_sort', `sort must be one of ${allowed.join(', ')}`, { allowed });
  }
  const ascending = orders[key];
  return { sort, comparator: descending ? (left, right) => ascending(right, left) : ascending };
}

/** The search term as the server compares it (ASCII lower case), null for no filter; a term it refuses throws its 400. */
export function searchTerm(raw: string | null): string | null {
  const q = raw === null ? '' : trimSearch(raw);
  if (!q) return null;
  // Printable ASCII is 0x20 to 0x7E: no control characters and nothing outside ASCII.
  if (q.length > MAX_SEARCH || /[^\x20-\x7e]/.test(q)) throw badRequest('q', 'invalid_search', `q must be printable ASCII of at most ${MAX_SEARCH} characters`, { max_length: MAX_SEARCH });
  return asciiLower(q);
}

export function mnemonic(field: 'type' | 'class', raw: string | null): string | null {
  if (raw === null) return null;
  if (raw.length === 0 || raw.length > 16 || !/^[A-Za-z0-9]+$/.test(raw)) throw badRequest(field, field === 'class' ? 'invalid_record_class' : 'invalid_record_type', `${field} must be a record ${field} mnemonic`);
  return asciiUpper(raw);
}

export function activeFilter(raw: string | null): boolean | null {
  if (raw === null) return null;
  if (raw === 'true' || raw === 'false') return raw === 'true';
  throw badRequest('active', 'invalid_query', 'active must be true or false');
}

/** Record filters as the server applies them: each already read by searchTerm, mnemonic and activeFilter. */
export interface RecordFilter { q: string | null; rtype: string | null; rclass: string | null; active: boolean | null }

export function recordMatches(record: FilterableRecord, { q, rtype, rclass, active }: RecordFilter): boolean {
  return (q === null || [record.name, record.rtype, record.rclass, record.rdata].some(field => asciiLower(field).includes(q)))
    && (rtype === null || record.rtype === rtype)
    && (rclass === null || record.rclass === rclass)
    && (active === null || record.active === active);
}

export function zoneMatches(zone: SortableZone, q: string | null, active: boolean | null): boolean {
  return (q === null || asciiLower(zone.name).includes(q)) && (active === null || zone.active === active);
}
