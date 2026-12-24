import { createContext, useContext } from 'react';
import type { CurrentSession } from './api';

/**
 * What the signed-in caller may do (SEC-015), so the UI offers only that. The
 * server decides on every request; this only keeps controls that would be
 * refused off the page. When the answer cannot be read, everything is shown
 * and the server refuses what it must.
 */
export interface Access {
  /** The name in the audit log, or null when it is not known. */
  principal: string | null;
  /** Reaches only its zones: no server-wide page, no new zone. */
  zonesOnly: boolean;
  /** May change server-wide data and create zones. */
  canWriteServer: boolean;
  /** May change something, on the server or in a zone. */
  canWriteAnything: boolean;
  canWriteZone: (zone: string) => boolean;
}

export const FULL_ACCESS: Access = { principal: null, zonesOnly: false, canWriteServer: true, canWriteAnything: true, canWriteZone: () => true };

const canonical = (zone: string) => `${zone.replace(/\.$/, '').toLowerCase()}.`;

export function accessOf(session: CurrentSession): Access {
  const admin = session.role === 'admin';
  const zones = new Set(session.zones.filter(entry => entry.role === 'admin').map(entry => canonical(entry.zone)));
  return {
    principal: session.principal,
    zonesOnly: session.role === null,
    canWriteServer: admin,
    canWriteAnything: admin || zones.size > 0,
    canWriteZone: zone => admin || zones.has(canonical(zone)),
  };
}

export const AccessContext = createContext<Access>(FULL_ACCESS);

export const useAccess = () => useContext(AccessContext);
