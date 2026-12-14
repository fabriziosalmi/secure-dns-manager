import { isSupportedDnssecBitmapType, RECORD_INPUTS, type RecordType } from './recordTypes';
import type { MessageKey } from '../i18n/I18nProvider';
import { parseTxtPresentation } from './txtStrings';

export interface RecordValidationInput {
  type: string;
  name: string;
  zone: string;
  ttl: number;
  fields: Record<string, string>;
}

export interface RecordValidationIssue {
  field: 'name' | 'ttl' | 'rdata';
  message: MessageKey;
}

function validIpv4(value: string): boolean {
  const parts = value.split('.');
  return parts.length === 4 && parts.every(part => /^\d{1,3}$/.test(part) && (part === '0' || !part.startsWith('0')) && Number(part) <= 255);
}

function validIpv6(value: string): boolean {
  if (!value.includes(':') || value.includes('%')) return false;
  const sections = value.split('::');
  if (sections.length > 2) return false;
  const groups = sections.flatMap(section => section ? section.split(':') : []);
  if (groups.some(group => !group)) return false;
  let count = 0;
  for (let index = 0; index < groups.length; index += 1) {
    const group = groups[index];
    if (group.includes('.')) {
      if (index !== groups.length - 1 || !validIpv4(group)) return false;
      count += 2;
    } else {
      if (!/^[\da-f]{1,4}$/i.test(group)) return false;
      count += 1;
    }
  }
  return sections.length === 2 ? count < 8 : count === 8;
}

function dnsWireLength(name: string): number | null {
  if (name === '.') return 1;
  const withoutFinalDot = name.endsWith('.') ? name.slice(0, -1) : name;
  if (!withoutFinalDot) return null;
  const labels = withoutFinalDot.split('.');
  if (labels.some(label => !label || new TextEncoder().encode(label).length > 63)) return null;
  const wireLength = labels.reduce((length, label) => length + 1 + new TextEncoder().encode(label).length, 1);
  return wireLength <= 255 ? wireLength : null;
}

function validOwnerName(name: string): boolean {
  if (dnsWireLength(name) === null || name === '.') return false;
  const labels = name.endsWith('.') ? name.slice(0, -1).split('.') : name.split('.');
  return labels.every(label => {
    const validCharacters = label === '*' || [...new TextEncoder().encode(label)].every(byte =>
      (byte >= 48 && byte <= 57) || (byte >= 65 && byte <= 90) || (byte >= 97 && byte <= 122) || byte === 45 || byte === 95);
    return validCharacters && !label.startsWith('-') && !label.endsWith('-');
  });
}

function validBase64(value: string): boolean {
  const compact = value.replace(/\s+/g, '');
  if (!compact || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(compact)) return false;
  const padding = compact.endsWith('==') ? 2 : compact.endsWith('=') ? 1 : 0;
  return Math.floor(compact.length * 3 / 4) - padding > 0;
}

function validNsec3Hash(value: string, algorithm: string): boolean {
  if (!/^[0-9a-v]+$/i.test(value)) return false;
  let accumulator = 0;
  let bits = 0;
  let bytes = 0;
  for (const character of value.toUpperCase()) {
    const code = character.charCodeAt(0);
    const digit = code >= 48 && code <= 57 ? code - 48 : code - 55;
    accumulator = (accumulator << 5) | digit;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes += 1;
      accumulator &= (1 << bits) - 1;
    }
  }
  return bytes > 0 && accumulator === 0 && (algorithm !== '1' || bytes === 20);
}

function validUriTarget(value: string): boolean {
  if (!/^[A-Za-z][A-Za-z0-9+.-]*:/.test(value) || value.length === 0 || value.length > 65_531) return false;
  if (/[^A-Za-z0-9\-._~:/?#[\]@!$&'()*+,;=%]/.test(value)) return false;
  return !/%(?![\da-f]{2})/i.test(value);
}

export function validateRecordInput(input: RecordValidationInput): RecordValidationIssue | null {
  const normalizedType = input.type.toUpperCase();
  if (!validOwnerName(input.name.trim())) return { field: 'name', message: 'invalidDnsName' };
  const normalizedName = input.name.trim().replace(/\.$/, '').toLowerCase();
  const normalizedZone = input.zone.trim().replace(/\.$/, '').toLowerCase();
  if (normalizedName !== normalizedZone && !normalizedName.endsWith(`.${normalizedZone}`)) {
    return { field: 'name', message: 'nameOutsideZone' };
  }
  if (!Number.isSafeInteger(input.ttl) || input.ttl < 0 || input.ttl > 2_147_483_647) {
    return { field: 'ttl', message: 'invalidTtl' };
  }

  if (normalizedType === 'A' && !validIpv4(input.fields.address ?? '')) return { field: 'rdata', message: 'invalidIpv4' };
  if (normalizedType === 'AAAA' && !validIpv6(input.fields.address ?? '')) return { field: 'rdata', message: 'invalidIpv6' };
  if (['NS', 'CNAME', 'PTR', 'DNAME'].includes(normalizedType) && !input.fields.target?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (['MD', 'MF', 'MB', 'MG', 'MR'].includes(normalizedType) && !input.fields.target?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'MINFO' && (!input.fields.mailboxName?.endsWith('.') || !input.fields.errorMailboxName?.endsWith('.'))) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'MX' && !input.fields.exchange?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'AFSDB' && !input.fields.hostname?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'RT' && !input.fields.intermediateHost?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'X25') {
    const address = input.fields.address ?? '';
    if (!/^[0-9]{4,255}$/.test(address)) return { field: 'rdata', message: 'invalidX25Address' };
  }
  if (normalizedType === 'WKS') {
    if (!validIpv4(input.fields.address ?? '')) return { field: 'rdata', message: 'invalidIpv4' };
    const protocol = input.fields.protocol ?? '';
    if (!/^(?:\d{1,3}|[A-Za-z][A-Za-z0-9_-]*)$/.test(protocol) || (/^\d+$/.test(protocol) && Number(protocol) > 255)) {
      return { field: 'rdata', message: 'invalidWksProtocol' };
    }
    const services = (input.fields.services ?? '').trim().split(/\s+/).filter(Boolean);
    if (services.some(service => !/^(?:\d{1,5}|[A-Za-z][A-Za-z0-9-]*)$/.test(service) || (/^\d+$/.test(service) && Number(service) > 65535))) {
      return { field: 'rdata', message: 'invalidWksService' };
    }
  }
  if (normalizedType === 'ISDN') {
    const address = input.fields.address ?? '';
    const subaddress = input.fields.subaddress ?? '';
    if (address.length < 1 || address.length > 255 || Array.from(address).some(character => character.charCodeAt(0) > 0x7f)) {
      return { field: 'rdata', message: 'invalidISDNAddress' };
    }
    if (subaddress && (subaddress.length > 255 || !/^[\da-f]+$/i.test(subaddress))) {
      return { field: 'rdata', message: 'invalidISDNSubaddress' };
    }
  }
  if (normalizedType === 'TXT') {
    const text = input.fields.text ?? '';
    // RFC 3597 generic data is left to the server's generic parser.
    if (!text.trimStart().startsWith('\\#')) {
      const parsed = parseTxtPresentation(text);
      if (!parsed.ok) return { field: 'rdata', message: parsed.issue };
    }
  }
  if (normalizedType === 'SRV' && !input.fields.target?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (['SVCB', 'HTTPS'].includes(normalizedType) && input.fields.target !== '.' && !input.fields.target?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
  if (normalizedType === 'NSEC') {
    if (!input.fields.nextName?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
    const bitmapTypes = (input.fields.typesPresent ?? '').trim().split(/\s+/);
    if (!bitmapTypes.length || bitmapTypes.some(type => !isSupportedDnssecBitmapType(type))) return { field: 'rdata', message: 'invalidNsecBitmapType' };
  }
  if (normalizedType === 'NSEC3') {
    const salt = input.fields.salt ?? '';
    if (salt !== '-' && (!/^(?:[\da-f]{2}){1,255}$/i.test(salt))) return { field: 'rdata', message: 'invalidNsec3Salt' };
    if (!validNsec3Hash(input.fields.nextHash ?? '', input.fields.algorithm ?? '')) return { field: 'rdata', message: 'invalidNsec3Hash' };
    const bitmap = (input.fields.typesPresent ?? '').trim();
    if (bitmap && bitmap.split(/\s+/).some(type => !isSupportedDnssecBitmapType(type))) return { field: 'rdata', message: 'invalidNsecBitmapType' };
  }
  if (normalizedType === 'NSEC3PARAM') {
    if (input.fields.flags !== '0') return { field: 'rdata', message: 'nsec3ParamFlagsMustBeZero' };
    const salt = input.fields.salt ?? '';
    if (salt !== '-' && !/^(?:[\da-f]{2}){1,255}$/i.test(salt)) return { field: 'rdata', message: 'invalidNsec3Salt' };
  }
  if (normalizedType === 'NAPTR') {
    if (!input.fields.replacement?.endsWith('.')) return { field: 'rdata', message: 'targetNeedsFqdn' };
    if (!/^[A-Za-z0-9]*$/.test(input.fields.flags ?? '')) return { field: 'rdata', message: 'naptrFlagsInvalid' };
    if (['flags', 'service', 'regexp'].some(key => new TextEncoder().encode(input.fields[key] ?? '').length > 255)) {
      return { field: 'rdata', message: 'invalidCharacterStringLength' };
    }
    if ((input.fields.regexp ?? '') !== '' && input.fields.replacement !== '.') {
      return { field: 'rdata', message: 'naptrSubstitutionExclusive' };
    }
  }

  const schema = RECORD_INPUTS[normalizedType as RecordType];
  for (const field of schema?.fields ?? []) {
    if (field.numeric) {
      const value = input.fields[field.key] ?? '';
      const numeric = Number(value);
      if (!/^\d+$/.test(value) || !Number.isSafeInteger(numeric) || numeric < field.numeric.min || numeric > field.numeric.max) {
        return { field: 'rdata', message: 'invalidRecordNumber' };
      }
    }
  }
  const cdsDeleteSignal = normalizedType === 'CDS' && input.fields.keyTag === '0' && input.fields.algorithm === '0' && input.fields.digestType === '0' && input.fields.digest === '0';
  if (normalizedType === 'CDS' && (input.fields.algorithm === '0' || input.fields.digestType === '0') && !cdsDeleteSignal) {
    return { field: 'rdata', message: 'invalidCdsDeleteSignal' };
  }
  if (normalizedType === 'DS' || normalizedType === 'CDS' && !cdsDeleteSignal) {
    const digest = input.fields.digest ?? '';
    if (!/^(?:[\da-f]{2})+$/i.test(digest)) return { field: 'rdata', message: 'invalidDsDigest' };
    const expectedBytes: Record<string, number> = { '1': 20, '2': 32, '4': 48 };
    const expected = expectedBytes[input.fields.digestType ?? ''];
    if (expected && digest.length !== expected * 2) return { field: 'rdata', message: 'invalidDsDigestLength' };
  }
  const cdnskeyDeleteSignal = normalizedType === 'CDNSKEY' && input.fields.flags === '0' && input.fields.protocol === '3' && input.fields.algorithm === '0' && input.fields.publicKey === '0';
  if (normalizedType === 'CDNSKEY' && input.fields.algorithm === '0' && !cdnskeyDeleteSignal) {
    return { field: 'rdata', message: 'invalidCdnskeyDeleteSignal' };
  }
  if (normalizedType === 'DNSKEY' || normalizedType === 'CDNSKEY' && !cdnskeyDeleteSignal) {
    if (input.fields.protocol !== '3') return { field: 'rdata', message: 'dnskeyProtocolMustBe3' };
    if (!validBase64(input.fields.publicKey ?? '')) return { field: 'rdata', message: 'invalidBase64' };
  }
  if (normalizedType === 'CERT') {
    const certType = input.fields.certificateType?.toUpperCase() ?? '';
    const certTypes = new Set(['PKIX', 'SPKI', 'PGP', 'IPKIX', 'ISPKI', 'IPGP', 'ACPKIX', 'IACPKIX', 'URI', 'OID']);
    if (!certTypes.has(certType) && (!/^\d+$/.test(certType) || Number(certType) > 65_535)) {
      return { field: 'rdata', message: 'invalidCertType' };
    }
    if (!validBase64(input.fields.certificate ?? '')) return { field: 'rdata', message: 'invalidCertData' };
  }
  if (normalizedType === 'OPENPGPKEY' && !validBase64(input.fields.publicKey ?? '')) {
    return { field: 'rdata', message: 'invalidOpenPgpKey' };
  }
  if (normalizedType === 'URI' && !validUriTarget(input.fields.uriTarget ?? '')) {
    return { field: 'rdata', message: 'invalidUriTarget' };
  }
  if (normalizedType === 'ZONEMD') {
    const digest = input.fields.digest ?? '';
    if (!/^(?:[\da-f]{2})+$/i.test(digest)) return { field: 'rdata', message: 'invalidHexData' };
    const algorithm = input.fields.hashAlgorithm;
    const expected = algorithm === '1' ? 48 : algorithm === '2' ? 64 : undefined;
    if (digest.length < 24 || (expected !== undefined && digest.length !== expected * 2)) return { field: 'rdata', message: 'invalidZonemdDigestLength' };
  }
  if (normalizedType === 'SSHFP') {
    const fingerprint = input.fields.fingerprint ?? '';
    if (!/^(?:[\da-f]{2})+$/i.test(fingerprint)) return { field: 'rdata', message: 'invalidHexData' };
    const expected = { '1': 20, '2': 32 }[input.fields.fingerprintType as '1' | '2'];
    if (expected && fingerprint.length !== expected * 2) return { field: 'rdata', message: 'invalidFingerprintLength' };
  }
  if (normalizedType === 'TLSA' || normalizedType === 'SMIMEA') {
    const association = input.fields.associationData ?? '';
    if (!/^(?:[\da-f]{2})+$/i.test(association)) return { field: 'rdata', message: 'invalidHexData' };
    const expected = { '1': 32, '2': 64 }[input.fields.matchingType as '1' | '2'];
    if (expected && association.length !== expected * 2) return { field: 'rdata', message: 'invalidAssociationDataLength' };
  }
  const genericMnemonic = ['DNAME', 'NAPTR', 'SSHFP', 'TLSA', 'SMIMEA', 'OPENPGPKEY', 'URI'].includes(normalizedType);
  if ((normalizedType === 'NSEC' || normalizedType === 'NSEC3' || genericMnemonic || normalizedType.startsWith('TYPE')) && input.fields.rdata?.trim().startsWith('\\#')) {
    const match = /^\\#\s+(\d+)\s*([\da-f]*)$/i.exec(input.fields.rdata.trim());
    if (!match || Number(match[1]) * 2 !== match[2].length) return { field: 'rdata', message: 'invalidGenericRdata' };
  }
  return null;
}
