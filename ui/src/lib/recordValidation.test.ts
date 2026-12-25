import { describe, expect, it } from 'vitest';
import { validateRecordInput } from './recordValidation';

const base = (overrides: Partial<Parameters<typeof validateRecordInput>[0]> = {}) => ({
  type: 'A', name: 'www.example.test.', zone: 'example.test.', ttl: 300, fields: { address: '192.0.2.1' }, ...overrides,
});

describe('record semantic validation', () => {
  it('accepts an in-zone owner and valid IPv4 record', () => {
    expect(validateRecordInput(base())).toBeNull();
  });

  it.each(['256.0.2.1', '192.0.2', '192.0.02.1', 'text'])('rejects invalid IPv4 input %s', address => {
    expect(validateRecordInput(base({ fields: { address } }))).toMatchObject({ field: 'rdata', message: 'invalidIpv4' });
  });

  it.each(['2001:db8::1', '::1', '::ffff:192.0.2.1', '2001:db8:0:0:0:0:0:1'])('accepts valid IPv6 address %s', address => {
    expect(validateRecordInput(base({ type: 'AAAA', fields: { address } }))).toBeNull();
  });

  it.each(['2001:::1', '1:2:3:4:5:6:7', 'gggg::1', 'fe80::1%en0'])('rejects invalid IPv6 address %s', address => {
    expect(validateRecordInput(base({ type: 'AAAA', fields: { address } }))).toMatchObject({ field: 'rdata', message: 'invalidIpv6' });
  });

  it.each(['0/25', '-a-', '*', '_sip._tcp', String.raw`first\.last`, String.raw`a\@b`, String.raw`\200`.repeat(63)])('accepts any octets in a label: %s', label => {
    expect(validateRecordInput(base({ name: `${label}.example.test.` }))).toBeNull();
  });

  it.each(['a@b', 'a;b', 'a..b', '.a', String.raw`\256`, String.raw`\25`, String.raw`\200`.repeat(64), 'à'])('rejects the owner label %s', label => {
    expect(validateRecordInput(base({ name: `${label}.example.test.` }))).toMatchObject({ field: 'name', message: 'invalidDnsName' });
  });

  it('rejects malformed, overlong, and out-of-zone owners at the name field', () => {
    expect(validateRecordInput(base({ name: 'bad name.example.test.' }))).toMatchObject({ field: 'name', message: 'invalidDnsName' });
    expect(validateRecordInput(base({ name: `${'a'.repeat(64)}.example.test.` }))).toMatchObject({ field: 'name', message: 'invalidDnsName' });
    expect(validateRecordInput(base({ name: 'www.notexample.test.' }))).toMatchObject({ field: 'name', message: 'nameOutsideZone' });
  });

  it('requires fully qualified domain-name RDATA targets', () => {
    expect(validateRecordInput(base({ type: 'MX', fields: { preference: '10', exchange: 'mail.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    expect(validateRecordInput(base({ type: 'AFSDB', fields: { subtype: '1', hostname: 'afs.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    expect(validateRecordInput(base({ type: 'DNAME', fields: { target: 'target.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    expect(validateRecordInput(base({ type: 'DNAME', fields: { target: 'target.example.test.' } }))).toBeNull();
  });

  it('validates RFC 1183 X25 decimal address and DNIC minimum length', () => {
    expect(validateRecordInput(base({ type: 'X25', fields: { address: '311061700956' } }))).toBeNull();
    for (const address of ['123', '12a4', '1'.repeat(256)]) {
      expect(validateRecordInput(base({ type: 'X25', fields: { address } })))
        .toMatchObject({ field: 'rdata', message: 'invalidX25Address' });
    }
  });

  it('validates RFC 1183 ISDN IA5 address and optional hexadecimal subaddress', () => {
    expect(validateRecordInput(base({ type: 'ISDN', fields: { address: '150862028003217', subaddress: '004' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'ISDN', fields: { address: '150862028003217', subaddress: '' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'ISDN', fields: { address: '', subaddress: '' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidISDNAddress' });
    expect(validateRecordInput(base({ type: 'ISDN', fields: { address: 'teléfono', subaddress: '' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidISDNAddress' });
    expect(validateRecordInput(base({ type: 'ISDN', fields: { address: '1234', subaddress: '00G' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidISDNSubaddress' });
  });

  it('validates WKS IPv4, protocol and port/service token bounds', () => {
    const fields = { address: '192.0.2.25', protocol: 'TCP', services: 'SMTP HTTP 53' };
    expect(validateRecordInput(base({ type: 'WKS', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'WKS', fields: { ...fields, address: '192.0.02.25' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidIpv4' });
    for (const protocol of ['256', '-1', 'TCP/UDP']) {
      expect(validateRecordInput(base({ type: 'WKS', fields: { ...fields, protocol } })))
        .toMatchObject({ field: 'rdata', message: 'invalidWksProtocol' });
    }
    for (const services of ['65536', '80/tcp', 'HTTP;SMTP']) {
      expect(validateRecordInput(base({ type: 'WKS', fields: { ...fields, services } })))
        .toMatchObject({ field: 'rdata', message: 'invalidWksService' });
    }
  });

  it('requires fully qualified names in legacy RFC 1035 mailbox records', () => {
    for (const type of ['MD', 'MF', 'MB', 'MG', 'MR']) {
      expect(validateRecordInput(base({ type, fields: { target: 'mailbox.example.test.' } }))).toBeNull();
      expect(validateRecordInput(base({ type, fields: { target: 'mailbox.example.test' } })))
        .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    }
    expect(validateRecordInput(base({ type: 'MINFO', fields: { mailboxName: 'postmaster.example.test.', errorMailboxName: 'errors.example.test.' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'MINFO', fields: { mailboxName: 'postmaster.example.test.', errorMailboxName: 'errors.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    expect(validateRecordInput(base({ type: 'MINFO', fields: { mailboxName: '.', errorMailboxName: '.' } }))).toBeNull();
  });

  it('requires a fully qualified RFC 1183 RT intermediate host', () => {
    expect(validateRecordInput(base({ type: 'RT', fields: { preference: '2', intermediateHost: 'relay.example.test.' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'RT', fields: { preference: '2', intermediateHost: 'relay.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
  });

  it('allows the RFC 9460 root target but requires absolute non-root targets', () => {
    expect(validateRecordInput(base({ type: 'HTTPS', fields: { priority: '1', target: '.', params: 'alpn=h2' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'SVCB', fields: { priority: '1', target: 'svc.example.test', params: '' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
  });

  it('validates NAPTR flags, character-string byte limits, and replacement form', () => {
    const fields = { order: '100', preference: '10', flags: 's', service: 'SIP+D2U', regexp: '', replacement: 'sip.example.test.' };
    expect(validateRecordInput(base({ type: 'NAPTR', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'NAPTR', fields: { ...fields, flags: 's!' } })))
      .toMatchObject({ field: 'rdata', message: 'naptrFlagsInvalid' });
    expect(validateRecordInput(base({ type: 'NAPTR', fields: { ...fields, service: 'x'.repeat(256) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidCharacterStringLength' });
    expect(validateRecordInput(base({ type: 'NAPTR', fields: { ...fields, regexp: '!^sip:(.*)$!\\1!', replacement: 'sip.example.test.' } })))
      .toMatchObject({ field: 'rdata', message: 'naptrSubstitutionExclusive' });
  });

  it('checks DS digest encoding and known digest lengths', () => {
    const fields = { keyTag: '12', algorithm: '8', digestType: '2', digest: 'AB'.repeat(32) };
    expect(validateRecordInput(base({ type: 'DS', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'DS', fields: { ...fields, digest: 'XYZ' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidDsDigest' });
    expect(validateRecordInput(base({ type: 'DS', fields: { ...fields, digest: 'AB'.repeat(20) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidDsDigestLength' });
  });

  it('checks SSHFP, TLSA, and SMIMEA association data lengths', () => {
    expect(validateRecordInput(base({ type: 'SSHFP', fields: { algorithm: '4', fingerprintType: '2', fingerprint: 'AB'.repeat(32) } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'SSHFP', fields: { algorithm: '4', fingerprintType: '2', fingerprint: 'AB'.repeat(20) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidFingerprintLength' });
    expect(validateRecordInput(base({ type: 'TLSA', fields: { usage: '3', selector: '1', matchingType: '1', associationData: 'AB'.repeat(32) } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'SMIMEA', fields: { usage: '3', selector: '1', matchingType: '2', associationData: 'AB'.repeat(64) } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'TLSA', fields: { usage: '3', selector: '1', matchingType: '1', associationData: 'xyz' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidHexData' });
    // UX-13: a TLSA or SMIMEA length error names the association data and the matching type, not a fingerprint.
    expect(validateRecordInput(base({ type: 'TLSA', fields: { usage: '3', selector: '1', matchingType: '1', associationData: 'AB' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidAssociationDataLength' });
    expect(validateRecordInput(base({ type: 'SMIMEA', fields: { usage: '3', selector: '1', matchingType: '2', associationData: 'AB'.repeat(32) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidAssociationDataLength' });
  });

  it('requires DNSKEY protocol 3 and non-empty valid Base64', () => {
    const fields = { flags: '257', protocol: '3', algorithm: '8', publicKey: 'AQIDBA==' };
    expect(validateRecordInput(base({ type: 'DNSKEY', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'DNSKEY', fields: { ...fields, protocol: '2' } })))
      .toMatchObject({ field: 'rdata', message: 'dnskeyProtocolMustBe3' });
    expect(validateRecordInput(base({ type: 'DNSKEY', fields: { ...fields, publicKey: '%%%=' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidBase64' });
  });

  it('validates CERT type, numeric fields, and non-empty Base64 certificate data', () => {
    const fields = { certificateType: 'PKIX', keyTag: '38696', algorithm: '8', certificate: 'AQIDBA==' };
    expect(validateRecordInput(base({ type: 'CERT', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CERT', fields: { ...fields, certificateType: 'OID' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CERT', fields: { ...fields, certificateType: '65536' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidCertType' });
    expect(validateRecordInput(base({ type: 'CERT', fields: { ...fields, keyTag: '65536' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidRecordNumber' });
    expect(validateRecordInput(base({ type: 'CERT', fields: { ...fields, certificate: '%%%=' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidCertData' });
  });

  it('validates CDS and CDNSKEY normal records and their exact delete signals', () => {
    const cds = { keyTag: '38696', algorithm: '8', digestType: '2', digest: 'ab'.repeat(32) };
    expect(validateRecordInput(base({ type: 'CDS', fields: cds }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDS', fields: { keyTag: '0', algorithm: '0', digestType: '0', digest: '0' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDS', fields: { keyTag: '0', algorithm: '0', digestType: '0', digest: '00' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDNSKEY', fields: { flags: '0', protocol: '3', algorithm: '0', publicKey: 'AA==' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDS', fields: { ...cds, algorithm: '0' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidCdsDeleteSignal' });
    const cdnskey = { flags: '257', protocol: '3', algorithm: '8', publicKey: 'AQIDBA==' };
    expect(validateRecordInput(base({ type: 'CDNSKEY', fields: cdnskey }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDNSKEY', fields: { flags: '0', protocol: '3', algorithm: '0', publicKey: '0' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'CDNSKEY', fields: { ...cdnskey, algorithm: '0' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidCdnskeyDeleteSignal' });
  });

  it('requires non-empty Base64 OPENPGPKEY data', () => {
    expect(validateRecordInput(base({ type: 'OPENPGPKEY', fields: { publicKey: 'AQIDBA==' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'OPENPGPKEY', fields: { publicKey: '-----BEGIN PGP PUBLIC KEY BLOCK-----' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidOpenPgpKey' });
    expect(validateRecordInput(base({ type: 'OPENPGPKEY', fields: { publicKey: '' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidOpenPgpKey' });
  });

  it('validates URI absolute targets and percent-encoding', () => {
    const fields = { priority: '10', weight: '1', uriTarget: 'https://example.com/a%20b' };
    expect(validateRecordInput(base({ type: 'URI', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'URI', fields: { ...fields, uriTarget: 'relative/path' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidUriTarget' });
    expect(validateRecordInput(base({ type: 'URI', fields: { ...fields, uriTarget: 'https://example.com/%xz' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidUriTarget' });
  });

  it('validates ZONEMD digest lengths and numeric fields', () => {
    const fields = { serial: '20', scheme: '1', hashAlgorithm: '1', digest: 'ab'.repeat(48) };
    expect(validateRecordInput(base({ type: 'ZONEMD', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'ZONEMD', fields: { ...fields, digest: 'ab'.repeat(47) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidZonemdDigestLength' });
    expect(validateRecordInput(base({ type: 'ZONEMD', fields: { ...fields, serial: '4294967296' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidRecordNumber' });
    expect(validateRecordInput(base({ type: 'ZONEMD', fields: { ...fields, hashAlgorithm: '240', digest: 'ab'.repeat(12) } }))).toBeNull();
  });

  it('validates NSEC next names and bitmap types', () => {
    const fields = { nextName: 'next.example.test.', typesPresent: 'A NS SOA TYPE65400' };
    expect(validateRecordInput(base({ type: 'NSEC', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'NSEC', fields: { ...fields, nextName: 'next.example.test' } })))
      .toMatchObject({ field: 'rdata', message: 'targetNeedsFqdn' });
    expect(validateRecordInput(base({ type: 'NSEC', fields: { ...fields, typesPresent: 'A OPT' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidNsecBitmapType' });
  });

  it('validates NSEC3 flags, salt, base32hex hash, and optional type bitmap', () => {
    const fields = { algorithm: '1', flags: '0', iterations: '0', salt: '-', nextHash: '0'.repeat(32), typesPresent: 'A NS' };
    expect(validateRecordInput(base({ type: 'NSEC3', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'NSEC3', fields: { ...fields, flags: '2' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidRecordNumber' });
    expect(validateRecordInput(base({ type: 'NSEC3', fields: { ...fields, salt: 'a' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidNsec3Salt' });
    expect(validateRecordInput(base({ type: 'NSEC3', fields: { ...fields, nextHash: '0'.repeat(31) } })))
      .toMatchObject({ field: 'rdata', message: 'invalidNsec3Hash' });
    expect(validateRecordInput(base({ type: 'NSEC3', fields: { ...fields, typesPresent: 'A ANY' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidNsecBitmapType' });
    expect(validateRecordInput(base({ type: 'NSEC3', fields: { ...fields, algorithm: '240', nextHash: '0123456789ABCDEFGHIJKLMNOPQRSTUV', typesPresent: '' } }))).toBeNull();
  });

  it('validates NSEC3PARAM reserved flags and salt length/encoding', () => {
    const fields = { algorithm: '1', flags: '0', iterations: '0', salt: 'a1b2' };
    expect(validateRecordInput(base({ type: 'NSEC3PARAM', fields }))).toBeNull();
    expect(validateRecordInput(base({ type: 'NSEC3PARAM', fields: { ...fields, flags: '1' } })))
      .toMatchObject({ field: 'rdata', message: 'nsec3ParamFlagsMustBeZero' });
    expect(validateRecordInput(base({ type: 'NSEC3PARAM', fields: { ...fields, salt: 'a' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidNsec3Salt' });
  });

  it('checks generic RFC 3597 byte counts while allowing TYPE#### zero-length data', () => {
    expect(validateRecordInput(base({ type: 'TYPE65400', fields: { rdata: '\\# 3 010203' } }))).toBeNull();
    expect(validateRecordInput(base({ type: 'TYPE65400', fields: { rdata: '\\# 2 010203' } })))
      .toMatchObject({ field: 'rdata', message: 'invalidGenericRdata' });
    expect(validateRecordInput(base({ type: 'TYPE65400', fields: { rdata: '\\# 0' } }))).toBeNull();
  });

  it('validates TTL as a bounded integer', () => {
    expect(validateRecordInput(base({ ttl: -1 }))).toMatchObject({ field: 'ttl', message: 'invalidTtl' });
    expect(validateRecordInput(base({ ttl: 2_147_483_648 }))).toMatchObject({ field: 'ttl', message: 'invalidTtl' });
  });
});
