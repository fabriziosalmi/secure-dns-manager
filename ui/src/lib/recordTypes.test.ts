import { describe, expect, it } from 'vitest';
import { decodeRecordFields, encodeRecordFields, isSupportedDnssecBitmapType, isSupportedRecordType, RECORD_CLASSES, RECORD_INPUTS, RECORD_TYPES } from './recordTypes';

describe('management record input contract', () => {
  it('keeps the UI record type options aligned with the supported API RR types', () => {
    expect(RECORD_TYPES).toEqual(['A', 'AAAA', 'NS', 'CNAME', 'PTR', 'MX', 'AFSDB', 'TXT', 'SRV', 'CAA', 'DS', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'SVCB', 'HTTPS', 'NSEC3PARAM', 'HINFO', 'DNAME', 'NAPTR', 'CERT', 'SSHFP', 'TLSA', 'SMIMEA', 'CDS', 'CDNSKEY', 'OPENPGPKEY', 'ZONEMD', 'URI', 'RP', 'X25', 'ISDN', 'RT', 'LOC', 'CSYNC', 'WKS', 'MD', 'MF', 'MB', 'MG', 'MR', 'MINFO']);
    expect(Object.keys(RECORD_INPUTS).sort()).toEqual([...RECORD_TYPES].sort());
    expect(RECORD_TYPES.every(isSupportedDnssecBitmapType)).toBe(true);
  });

  it('exposes only the record class accepted by managed zones', () => {
    expect(RECORD_CLASSES).toEqual(['IN']);
  });

  it('accepts known mnemonics and bounded RFC 3597 type codes only', () => {
    expect(isSupportedRecordType('aaaa')).toBe(true);
    expect(isSupportedRecordType('TYPE1')).toBe(true);
    expect(isSupportedRecordType('TYPE127')).toBe(true);
    expect(isSupportedRecordType('TYPE256')).toBe(true);
    expect(isSupportedRecordType('TYPE61439')).toBe(true);
    expect(isSupportedRecordType('TYPE65280')).toBe(true);
    expect(isSupportedRecordType('TYPE65534')).toBe(true);
    expect(isSupportedRecordType('TYPE65400')).toBe(true);
    expect(isSupportedRecordType('TYPE65536')).toBe(false);
    expect(isSupportedRecordType('TYPE0')).toBe(false);
    expect(isSupportedRecordType('TYPE41')).toBe(false);
    expect(isSupportedRecordType('TYPE128')).toBe(false);
    expect(isSupportedRecordType('TYPE255')).toBe(false);
    expect(isSupportedRecordType('TYPE61440')).toBe(true);
    expect(isSupportedRecordType('TYPE65000')).toBe(true);
    expect(isSupportedRecordType('TYPE65535')).toBe(false);
    expect(isSupportedRecordType('HINFO')).toBe(true);
    expect(isSupportedRecordType('TYPE')).toBe(false);
    // RR-004 / RR-006 / RR-007: SOA/TYPE6, SPF mnemonic, and query/meta mnemonics are excluded.
    expect(RECORD_TYPES).not.toContain('SOA');
    expect(RECORD_TYPES).not.toContain('SPF');
    expect(isSupportedRecordType('SOA')).toBe(false);
    expect(isSupportedRecordType('TYPE6')).toBe(false);
    expect(isSupportedRecordType('SPF')).toBe(false);
    expect(isSupportedRecordType('OPT')).toBe(false);
    expect(isSupportedRecordType('ANY')).toBe(false);
    expect(isSupportedRecordType('AXFR')).toBe(false);
    expect(isSupportedRecordType('IXFR')).toBe(false);
    expect(isSupportedRecordType('TYPE99')).toBe(true);
  });

  it('provides a type-specific example and translated help key for every RDATA format', () => {
    for (const type of RECORD_TYPES) {
      expect(RECORD_INPUTS[type].placeholder.length).toBeGreaterThan(0);
      expect(RECORD_INPUTS[type].hint).toMatch(/^rdataHint/);
      expect(RECORD_INPUTS[type].fields.length).toBeGreaterThan(0);
      for (const field of RECORD_INPUTS[type].fields) {
        expect(field.key.length).toBeGreaterThan(0);
        expect(field.label.length).toBeGreaterThan(0);
        expect(field.placeholder.length).toBeGreaterThan(0);
      }
    }
  });

  it.each([
    ['MX', '10 mail.example.com.'],
    ['AFSDB', '1 afs.example.com.'],
    ['X25', '311061700956'],
    ['ISDN', '"150862028003217" "004"'],
    ['ISDN', '"150862028003217"'],
    ['RT', '2 relay.example.com.'],
    ['SRV', '10 5 5060 sip.example.com.'],
    ['RP', 'hostmaster.example.com. contact.example.com.'],
    ['RP', '. .'],
    ['LOC', '42 21 54 N 71 6 18 W -24m 30m 10000m 10m'],
    ['CSYNC', '66 3 A NS AAAA'],
    ['WKS', '192.0.2.25 TCP SMTP HTTP domain'],
    ['MD', 'mailbox.example.com.'],
    ['MF', 'mailbox.example.com.'],
    ['MB', 'mailbox.example.com.'],
    ['MG', 'mailbox.example.com.'],
    ['MR', 'mailbox.example.com.'],
    ['MINFO', 'postmaster.example.com. errors.example.com.'],
    ['CAA', '0 issue "letsencrypt.org"'],
    ['DS', '38696 8 2 ABCDEF'],
    ['DNSKEY', '257 3 8 AQIDBA=='],
    ['SVCB', '1 . alpn=h2,h3 port=443'],
    ['HTTPS', '1 svc.example.com. mandatory=alpn,port alpn=h2 port=443'],
    ['HINFO', '"x86_64" "Linux"'],
    ['DNAME', 'target.example.com.'],
    ['NAPTR', '100 10 "s" "SIP+D2U" "" sip.example.com.'],
    ['NAPTR', '100 10 "" "" "!^sip:(.*)$!\\\\1!" .'],
    ['CERT', 'PKIX 38696 8 AQIDBA=='],
    ['CDS', `38696 8 2 ${'ab'.repeat(32)}`],
    ['CDNSKEY', '257 3 8 AQIDBA=='],
    ['OPENPGPKEY', 'AQIDBA=='],
    ['NSEC', 'next.example.com. A NS'],
    ['NSEC3', `1 0 0 - ${'0'.repeat(32)} A NS`],
    ['NSEC3PARAM', '1 0 0 a1b2'],
    ['ZONEMD', `20 1 1 ${'ab'.repeat(48)}`],
    ['URI', '10 1 "https://example.com/path"'],
    ['SSHFP', `4 2 ${'ab'.repeat(32)}`],
    ['TLSA', `3 1 1 ${'cd'.repeat(32)}`],
    ['SMIMEA', `3 1 2 ${'ef'.repeat(64)}`],
  ] as const)('round-trips structured %s presentation data', (type, rdata) => {
    expect(encodeRecordFields(type, decodeRecordFields(type, rdata))).toBe(rdata);
  });

  it('decodes generic RFC 3597 LOC bytes into editable fields', () => {
    const decoded = decodeRecordFields('LOC', '\\# 16 0033161389172dd070be15f000988d20');
    expect(encodeRecordFields('LOC', decoded)).toBe('42 21 54 N 71 6 18 W -24m 30m 10000m 10m');
  });

  it('decodes RFC 1183 ISDN wire character strings into editable fields', () => {
    expect(decodeRecordFields('ISDN', '\\# 20 0f31353038363230323830303332313703303034'))
      .toEqual({ address: '150862028003217', subaddress: '004' });
    expect(decodeRecordFields('ISDN', '\\# 16 0f313530383632303238303033323137'))
      .toEqual({ address: '150862028003217', subaddress: '' });
  });

  it('hydrates legacy RFC 3597 RT wire data into structured fields', () => {
    expect(decodeRecordFields('RT', '\\# 21 00020572656c6179076578616d706c6503636f6d00'))
      .toEqual({ preference: '2', intermediateHost: 'relay.example.com.' });
  });

  it('decodes the RFC 7477 CSYNC example wire data into editable fields', () => {
    const rdata = '\\# 12 000000420003000460000008';
    expect(decodeRecordFields('CSYNC', rdata)).toEqual({ serial: '66', flags: '3', typesPresent: 'A NS AAAA' });
    expect(encodeRecordFields('CSYNC', decodeRecordFields('CSYNC', rdata))).toBe('66 3 A NS AAAA');
    for (const withoutTypes of ['66 3', '\\# 6 000000420003']) {
      expect(decodeRecordFields('CSYNC', withoutTypes)).toEqual({ serial: '66', flags: '3', typesPresent: '' });
    }
  });

  it('hydrates RFC 3597 WKS wire RDATA into editable numeric protocol and ports', () => {
    const rdata = '\\# 16 c0000219060000004000000400000080';
    const fields = decodeRecordFields('WKS', rdata);
    expect(fields).toEqual({ address: '192.0.2.25', protocol: '6', services: '25 53 80' });
    expect(encodeRecordFields('WKS', fields)).toBe('192.0.2.25 6 25 53 80');
    expect(RECORD_INPUTS.WKS.fields[2].required).toBe(false);
  });

  it('hydrates legacy RFC 1035 mailbox wire records into editable names', () => {
    const oneName = '\\# 21 076d61696c626f78076578616d706c6503636f6d00';
    for (const type of ['MD', 'MF', 'MB', 'MG', 'MR'] as const) {
      expect(decodeRecordFields(type, oneName)).toEqual({ target: 'mailbox.example.com.' });
      expect(encodeRecordFields(type, decodeRecordFields(type, oneName))).toBe('mailbox.example.com.');
    }
    const minfo = '\\# 44 0a706f73746d6173746572076578616d706c6503636f6d00066572726f7273076578616d706c6503636f6d00';
    expect(decodeRecordFields('MINFO', minfo)).toEqual({ mailboxName: 'postmaster.example.com.', errorMailboxName: 'errors.example.com.' });
    expect(encodeRecordFields('MINFO', decodeRecordFields('MINFO', minfo))).toBe('postmaster.example.com. errors.example.com.');
  });

  it('round-trips SVCB/HTTPS params without consuming their whitespace-separated tail', () => {
    for (const rdata of [
      '1 svc.example.com. mandatory=alpn,port alpn=h2 port=443',
      '1 svc.example.com. tls-supported-groups=29,23 docpath=dns,query',
      '1 . docpath',
    ]) {
      expect(encodeRecordFields('HTTPS', decodeRecordFields('HTTPS', rdata))).toBe(rdata);
    }
    expect(RECORD_INPUTS.HTTPS.fields[2].required).toBe(false);
  });

  it('allows empty NAPTR character-string fields', () => {
    expect(RECORD_INPUTS.NAPTR.fields.slice(2, 5).every(field => field.required === false)).toBe(true);
    expect(encodeRecordFields('NAPTR', { order: '100', preference: '10', flags: '', service: '', regexp: '', replacement: '.' }))
      .toBe('100 10 "" "" "" .');
  });

  it('hydrates legacy RFC 3597 DNAME and NAPTR rows into editable structured fields', () => {
    expect(decodeRecordFields('DNAME', '\\# 5 03666f6f00')).toEqual({ target: 'foo.' });
    expect(decodeRecordFields('NAPTR', '\\# 32 0064000a0173075349502b4432550003736970076578616d706c6503636f6d00')).toEqual({
      order: '100', preference: '10', flags: 's', service: 'SIP+D2U', regexp: '', replacement: 'sip.example.com.',
    });
  });

  it('hydrates legacy CERT wire data and joins whitespace-separated Base64 chunks', () => {
    expect(decodeRecordFields('CERT', '\\# 9 000197280801020304')).toEqual({ certificateType: '1', keyTag: '38696', algorithm: '8', certificate: 'AQIDBA==' });
    expect(decodeRecordFields('CERT', 'PKIX 38696 8 AQID BA==')).toEqual({ certificateType: 'PKIX', keyTag: '38696', algorithm: '8', certificate: 'AQIDBA==' });
  });

  it('hydrates legacy CDS/CDNSKEY wire records including their exact deletion signals', () => {
    expect(decodeRecordFields('CDS', `\\# 36 97280802${'ab'.repeat(32)}`)).toEqual({ keyTag: '38696', algorithm: '8', digestType: '2', digest: 'ab'.repeat(32) });
    expect(decodeRecordFields('CDS', '\\# 5 0000000000')).toEqual({ keyTag: '0', algorithm: '0', digestType: '0', digest: '0' });
    expect(decodeRecordFields('CDNSKEY', '\\# 8 0101030801020304')).toEqual({ flags: '257', protocol: '3', algorithm: '8', publicKey: 'AQIDBA==' });
    expect(decodeRecordFields('CDNSKEY', '\\# 5 0000030000')).toEqual({ flags: '0', protocol: '3', algorithm: '0', publicKey: '0' });
  });

  it('hydrates legacy OPENPGPKEY wire bytes into the Base64 editor field', () => {
    expect(decodeRecordFields('OPENPGPKEY', '\\# 4 01020304')).toEqual({ publicKey: 'AQIDBA==' });
    expect(encodeRecordFields('OPENPGPKEY', decodeRecordFields('OPENPGPKEY', 'AQID BA=='))).toBe('AQIDBA==');
  });

  it('hydrates legacy URI wire data into structured priority, weight, and target fields', () => {
    expect(decodeRecordFields('URI', '\\# 28 000a000168747470733a2f2f6578616d706c652e636f6d2f70617468')).toEqual({
      priority: '10', weight: '1', uriTarget: 'https://example.com/path',
    });
  });

  it('hydrates legacy ZONEMD wire data into editable fields', () => {
    expect(decodeRecordFields('ZONEMD', `\\# 54 000000140101${'ab'.repeat(48)}`)).toEqual({ serial: '20', scheme: '1', hashAlgorithm: '1', digest: 'ab'.repeat(48) });
  });

  it('hydrates legacy NSEC wire name and type bitmap into structured fields', () => {
    const encoded = '\\# 21 046e657874076578616d706c6503636f6d00000160';
    const fields = { nextName: 'next.example.com.', typesPresent: 'A NS' };
    expect(decodeRecordFields('NSEC', encoded)).toEqual(fields);
    expect(encodeRecordFields('NSEC', fields)).toBe('next.example.com. A NS');
  });

  it('hydrates legacy NSEC3 wire data into structured fields', () => {
    const wire = `\\# 29 010000000014${'00'.repeat(20)}000160`;
    const fields = { algorithm: '1', flags: '0', iterations: '0', salt: '-', nextHash: '0'.repeat(32), typesPresent: 'A NS' };
    expect(decodeRecordFields('NSEC3', wire)).toEqual(fields);
    expect(encodeRecordFields('NSEC3', fields)).toBe(`1 0 0 - ${'0'.repeat(32)} A NS`);
  });

  it('hydrates legacy NSEC3PARAM wire data into structured fields', () => {
    const wire = '\\# 7 0100000002a1b2';
    const fields = { algorithm: '1', flags: '0', iterations: '0', salt: 'a1b2' };
    expect(decodeRecordFields('NSEC3PARAM', wire)).toEqual(fields);
    expect(encodeRecordFields('NSEC3PARAM', fields)).toBe('1 0 0 a1b2');
  });

  it('quotes and escapes CAA values for the management parser', () => {
    const values = { flags: '0', tag: 'issue', value: 'ca.example "production"' };
    const encoded = encodeRecordFields('CAA', values);
    expect(encoded).toBe('0 issue "ca.example \\"production\\""');
    expect(decodeRecordFields('CAA', encoded)).toEqual(values);

    const withBackslash = { flags: '128', tag: 'iodef', value: 'mailto:security\\team@example.com' };
    const escaped = encodeRecordFields('CAA', withBackslash);
    expect(escaped).toBe('128 iodef "mailto:security\\\\team@example.com"');
    expect(decodeRecordFields('CAA', escaped)).toEqual(withBackslash);
  });

  it('quotes HINFO character strings containing quotes and backslashes', () => {
    const values = { cpu: 'x86"64', os: 'Linux\\5' };
    expect(decodeRecordFields('HINFO', encodeRecordFields('HINFO', values))).toEqual(values);
  });
});
