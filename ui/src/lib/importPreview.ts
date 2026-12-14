import type { ZoneExportDocument } from './zoneExport';
import { activeFilter, mnemonic, RECORD_ORDERS, recordMatches, searchTerm, sortOrder, type FilterableRecord, type SortableRecord } from './listSemantics';

export type ImportRecord = ZoneExportDocument['records'][number];
export interface RecordChange {
  action: 'create' | 'update' | 'delete';
  before: ImportRecord | null;
  after: ImportRecord | null;
}

/**
 * One row of the import preview table: a record change, read through the
 * record it names (the record after the import, or the one it deletes).
 * `id` is the change's position in the server's preview, which lists changes
 * in its canonical record order (name, type, class, RDATA wire form,
 * src/api/imports.rs change_sort_key): a change has no record id, and its
 * position plays the id's part as the last tie-breaker of every sort.
 */
export interface PreviewRow extends SortableRecord, FilterableRecord {
  change: RecordChange;
}

export function previewRows(changes: readonly RecordChange[]): PreviewRow[] {
  return changes.map((change, position) => {
    const record = change.after ?? change.before!;
    return { id: position, name: record.name, rtype: record.rtype, rclass: record.rclass, rdata: record.rdata, ttl: record.ttl, active: record.active, change };
  });
}

/** The preview table's filters, named and written as the record listing's query parameters ('' is unset). */
export interface PreviewQuery { q: string; type: string; active: string; sort: string }

/**
 * The rows of the preview a record listing with the same parameters would
 * return, in the same order (UI-007). The preview is a document the server
 * already returned, so it is filtered here, with exactly the server's list
 * semantics (lib/listSemantics, shared with the demo): an ASCII-only
 * case-insensitive search over name, type, class and RDATA, an exact type,
 * the status, and the bytewise sort with the same tie-breakers. A search the
 * server would refuse throws the server's 400 (field q).
 */
export function filterPreview(rows: readonly PreviewRow[], { q, type, active, sort }: PreviewQuery): PreviewRow[] {
  const filter = { q: searchTerm(q), rtype: type ? mnemonic('type', type) : null, rclass: null, active: active ? activeFilter(active) : null };
  const { comparator } = sortOrder(sort || null, RECORD_ORDERS);
  return rows.filter(row => recordMatches(row, filter)).sort(comparator);
}
