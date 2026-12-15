import type { DnsRecord, Zone } from './api';

export interface ZoneExportDocument {
  format: 'secure-dns-manager.zone-export';
  version: 1;
  exported_at: string;
  zone: {
    name: string;
    active: boolean;
    soa: {
      mname: string;
      rname: string;
      serial: number;
      refresh: number;
      retry: number;
      expire: number;
      minimum: number;
      ttl: number;
    };
  };
  records: Array<{
    name: string;
    rtype: string;
    rtype_code?: number;
    rclass: string;
    ttl: number;
    rdata: string;
    active: boolean;
  }>;
}

function compareText(left: string, right: string): number {
  return left < right ? -1 : left > right ? 1 : 0;
}

/** Builds a portable, versioned snapshot without database-only identifiers. */
export function createZoneExport(zone: Zone, records: readonly DnsRecord[], exportedAt = new Date()): ZoneExportDocument {
  const portableRecords = records.map(({ name, rtype, rclass, ttl, rdata, active }) => ({
    name, rtype, rclass, ttl, rdata, active,
  })).sort((left, right) => {
    const fields = [
      compareText(left.name.toLowerCase(), right.name.toLowerCase()),
      compareText(left.name, right.name),
      compareText(left.rtype, right.rtype),
      compareText(left.rclass, right.rclass),
      left.ttl - right.ttl,
      compareText(left.rdata, right.rdata),
      Number(left.active) - Number(right.active),
    ];
    return fields.find(result => result !== 0) ?? 0;
  });

  return {
    format: 'secure-dns-manager.zone-export',
    version: 1,
    exported_at: exportedAt.toISOString(),
    zone: {
      name: zone.name,
      active: zone.active,
      soa: {
        mname: zone.soa_mname,
        rname: zone.soa_rname,
        serial: zone.soa_serial,
        refresh: zone.soa_refresh,
        retry: zone.soa_retry,
        expire: zone.soa_expire,
        minimum: zone.soa_minimum,
        ttl: zone.soa_ttl,
      },
    },
    records: portableRecords,
  };
}

export function zoneExportFilename(zoneName: string): string {
  const safeName = zoneName
    .replace(/\.$/, '')
    .replace(/[^a-z0-9._-]+/gi, '_')
    .replace(/^[_\x2e-]+/, '')
    .replace(/\.{2,}/g, '.')
    .replace(/^[.-]+|[.-]+$/g, '');
  return `${safeName || 'zone'}.json`;
}

export function downloadZoneExport(document: ZoneExportDocument): void {
  const blob = new Blob([`${JSON.stringify(document, null, 2)}\n`], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const anchor = window.document.createElement('a');
  anchor.href = url;
  anchor.download = zoneExportFilename(document.zone.name);
  anchor.hidden = true;
  try {
    window.document.body.append(anchor);
    anchor.click();
  } finally {
    anchor.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 0);
  }
}
