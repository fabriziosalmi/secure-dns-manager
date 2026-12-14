import { describe, expect, it } from 'vitest';
import { soaUpdatePayload } from './soaUpdate';

describe('SOA update payload', () => {
  it('omits an unchanged serial so the API can advance it automatically', () => {
    expect(soaUpdatePayload({ soa_mname: 'ns2.example.test.', soa_serial: 7 }, 7))
      .toEqual({ soa_mname: 'ns2.example.test.' });
  });

  it('preserves an operator-supplied serial for RFC 1982 validation', () => {
    expect(soaUpdatePayload({ soa_mname: 'ns2.example.test.', soa_serial: 8 }, 7))
      .toEqual({ soa_mname: 'ns2.example.test.', soa_serial: 8 });
  });
});
