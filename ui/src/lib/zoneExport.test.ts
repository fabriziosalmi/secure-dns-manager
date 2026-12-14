import { afterEach, describe, expect, it, vi } from 'vitest';
import type { DnsRecord, Zone } from './api';
import { createZoneExport, downloadZoneExport, zoneExportFilename } from './zoneExport';

const zone: Zone = {
  id: 7,
  name: 'example.test.',
  soa_mname: 'ns1.example.test.',
  soa_rname: 'hostmaster.example.test.',
  soa_serial: 42,
  soa_refresh: 3600,
  soa_retry: 900,
  soa_expire: 604800,
  soa_minimum: 300,
  soa_ttl: 3600,
  active: true,
  revision: 4,
  etag: 'private-etag',
};

const record = (id: number, name: string, rdata: string): DnsRecord => ({
  id,
  zone_id: zone.id,
  name,
  rtype: 'A',
  rclass: 'IN',
  ttl: 300,
  rdata,
  active: true,
});

afterEach(() => {
  vi.restoreAllMocks();
  vi.unstubAllGlobals();
});

describe('zone JSON export', () => {
  it('creates a versioned portable document with complete SOA and canonically ordered records', () => {
    const exportedAt = new Date('2026-11-03T12:00:00.000Z');
    const document = createZoneExport(zone, [
      record(2, 'z.example.test.', '192.0.2.20'),
      record(1, 'a.example.test.', '192.0.2.10'),
    ], exportedAt);

    expect(document).toEqual({
      format: 'secure-dns-manager.zone-export',
      version: 1,
      exported_at: '2026-11-03T12:00:00.000Z',
      zone: {
        name: 'example.test.',
        active: true,
        soa: {
          mname: 'ns1.example.test.',
          rname: 'hostmaster.example.test.',
          serial: 42,
          refresh: 3600,
          retry: 900,
          expire: 604800,
          minimum: 300,
          ttl: 3600,
        },
      },
      records: [
        { name: 'a.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true },
        { name: 'z.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.20', active: true },
      ],
    });
    expect(JSON.stringify(document)).not.toContain('private-etag');
    expect(JSON.stringify(document)).not.toContain('"zone_id"');
    expect(JSON.stringify(document)).not.toContain('"id"');
  });

  it('uses a deterministic case-sensitive tie-break for case-insensitive DNS names', () => {
    const upper = record(1, 'WWW.example.test.', '192.0.2.10');
    const lower = record(2, 'www.example.test.', '192.0.2.10');
    const forward = createZoneExport(zone, [upper, lower]);
    const reverse = createZoneExport(zone, [lower, upper]);

    expect(forward.records).toEqual(reverse.records);
    expect(forward.records.map(item => item.name)).toEqual(['WWW.example.test.', 'www.example.test.']);
  });

  it('sanitizes the downloaded filename and uses a JSON blob', async () => {
    expect(zoneExportFilename('../bad/name.test.')).toBe('bad_name.test.json');
    expect(zoneExportFilename('...')).toBe('zone.json');

    const createObjectURL = vi.fn((blob: Blob) => {
      expect(blob).toBeInstanceOf(Blob);
      return 'blob:zone-export';
    });
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    const click = vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => {});
    const append = vi.spyOn(document.body, 'append');
    const exported = createZoneExport(zone, [], new Date('2026-11-03T12:00:00.000Z'));

    downloadZoneExport(exported);

    expect(createObjectURL).toHaveBeenCalledTimes(1);
    const blob = createObjectURL.mock.calls[0][0] as Blob;
    expect(blob.type).toBe('application/json;charset=utf-8');
    expect(append).toHaveBeenCalledWith(expect.objectContaining({ download: 'example.test.json', href: 'blob:zone-export' }));
    expect(click).toHaveBeenCalledTimes(1);
    expect(document.querySelector('a[download]')).toBeNull();
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:zone-export');
  });

  it('revokes the object URL and removes the temporary link if download dispatch throws', async () => {
    const createObjectURL = vi.fn(() => 'blob:zone-export');
    const revokeObjectURL = vi.fn();
    vi.stubGlobal('URL', { createObjectURL, revokeObjectURL });
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(() => { throw new Error('download blocked'); });

    expect(() => downloadZoneExport(createZoneExport(zone, []))).toThrow('download blocked');
    expect(document.querySelector('a[download]')).toBeNull();
    await new Promise(resolve => setTimeout(resolve, 0));
    expect(revokeObjectURL).toHaveBeenCalledWith('blob:zone-export');
  });
});
