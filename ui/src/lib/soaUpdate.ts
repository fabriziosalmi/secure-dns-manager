import type { Zone } from './api';

/**
 * An unchanged serial means "let the API advance it" when SOA fields change.
 * Keep a serial supplied by the operator so the API can validate it using
 * RFC 1982 serial arithmetic.
 */
export function soaUpdatePayload(draft: Partial<Zone>, currentSerial: number): Partial<Zone> {
  if (draft.soa_serial !== currentSerial) return draft;
  const fields = { ...draft };
  delete fields.soa_serial;
  return fields;
}
