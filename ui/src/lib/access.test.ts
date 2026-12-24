import { describe, expect, it } from 'vitest';
import { accessOf } from './access';

describe('what the UI offers a caller', () => {
  const session = { principal: 'oidc:ada', kind: 'oidc' as const, session_id: 1, expires_at_unix: 1 };
  it('an administrator of zones writes there and has no server page', () => {
    const access = accessOf({ ...session, role: null, zones: [{ zone: 'own.test.', role: 'admin' }, { zone: 'read.test.', role: 'readonly' }] });
    expect(access).toMatchObject({ zonesOnly: true, canWriteServer: false, canWriteAnything: true });
    expect(['own.test.', 'OWN.test', 'read.test.', 'sub.own.test.', 'other.test.'].map(access.canWriteZone)).toEqual([true, true, false, false, false]);
  });
  it('a server-wide reader with one zone of its own', () => {
    const access = accessOf({ ...session, role: 'readonly', zones: [{ zone: 'own.test.', role: 'admin' }] });
    expect(access).toMatchObject({ zonesOnly: false, canWriteServer: false, canWriteAnything: true });
    expect(access.canWriteZone('own.test.')).toBe(true);
    expect(access.canWriteZone('other.test.')).toBe(false);
  });
  it('an administrator writes everywhere, a reader nowhere', () => {
    expect(accessOf({ ...session, role: 'admin', zones: [] }).canWriteZone('any.test.')).toBe(true);
    expect(accessOf({ ...session, role: 'readonly', zones: [] })).toMatchObject({ zonesOnly: false, canWriteAnything: false });
  });
});
