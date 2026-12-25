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

type Fields = Record<string, string>;
type FieldValidator = (fields: Fields) => MessageKey | null;

const CERT_TYPES = new Set(['PKIX', 'SPKI', 'PGP', 'IPKIX', 'ISPKI', 'IPGP', 'ACPKIX', 'IACPKIX', 'URI', 'OID']);
const GENERIC_MNEMONIC_TYPES = new Set(['NSEC', 'NSEC3', 'DNAME', 'NAPTR', 'SSHFP', 'TLSA', 'SMIMEA', 'OPENPGPKEY', 'URI']);
const DS_DIGEST_BYTES: Record<string, number> = { '1': 20, '2': 32, '4': 48 };
const SSHFP_DIGEST_BYTES: Record<string, number> = { '1': 20, '2': 32 };
const TLSA_DIGEST_BYTES: Record<string, number> = { '1': 32, '2': 64 };
const ZONEMD_DIGEST_BYTES: Record<string, number> = { '1': 48, '2': 64 };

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

function validNsec3Salt(salt: string): boolean {
  return salt === '-' || /^(?:[\da-f]{2}){1,255}$/i.test(salt);
}

function isEvenHex(value: string): boolean {
  return /^(?:[\da-f]{2})+$/i.test(value);
}

const requireFqdn = (key: string): FieldValidator => fields =>
  fields[key]?.endsWith('.') ? null : 'targetNeedsFqdn';

function validateWks(fields: Fields): MessageKey | null {
  if (!validIpv4(fields.address ?? '')) return 'invalidIpv4';
  const protocol = fields.protocol ?? '';
  if (!/^(?:\d{1,3}|[A-Za-z][A-Za-z0-9_-]*)$/.test(protocol) || (/^\d+$/.test(protocol) && Number(protocol) > 255)) {
    return 'invalidWksProtocol';
  }
  const services = (fields.services ?? '').trim().split(/\s+/).filter(Boolean);
  if (services.some(service => !/^(?:\d{1,5}|[A-Za-z][A-Za-z0-9-]*)$/.test(service) || (/^\d+$/.test(service) && Number(service) > 65535))) {
    return 'invalidWksService';
  }
  return null;
}

function validateIsdn(fields: Fields): MessageKey | null {
  const address = fields.address ?? '';
  const subaddress = fields.subaddress ?? '';
  if (address.length < 1 || address.length > 255 || Array.from(address).some(ch => ch.charCodeAt(0) > 0x7f)) {
    return 'invalidISDNAddress';
  }
  if (subaddress && (subaddress.length > 255 || !/^[\da-f]+$/i.test(subaddress))) {
    return 'invalidISDNSubaddress';
  }
  return null;
}

function validateTxt(fields: Fields): MessageKey | null {
  const text = fields.text ?? '';
  // RFC 3597 generic data is left to the server's generic parser.
  if (text.trimStart().startsWith('\\#')) return null;
  const parsed = parseTxtPresentation(text);
  return parsed.ok ? null : parsed.issue;
}

function validateNsec(fields: Fields): MessageKey | null {
  if (!fields.nextName?.endsWith('.')) return 'targetNeedsFqdn';
  const bitmapTypes = (fields.typesPresent ?? '').trim().split(/\s+/);
  if (!bitmapTypes.length || bitmapTypes.some(type => !isSupportedDnssecBitmapType(type))) {
    return 'invalidNsecBitmapType';
  }
  return null;
}

function validateNsec3(fields: Fields): MessageKey | null {
  if (!validNsec3Salt(fields.salt ?? '')) return 'invalidNsec3Salt';
  if (!validNsec3Hash(fields.nextHash ?? '', fields.algorithm ?? '')) return 'invalidNsec3Hash';
  const bitmap = (fields.typesPresent ?? '').trim();
  if (bitmap && bitmap.split(/\s+/).some(type => !isSupportedDnssecBitmapType(type))) {
    return 'invalidNsecBitmapType';
  }
  return null;
}

function validateNsec3Param(fields: Fields): MessageKey | null {
  if (fields.flags !== '0') return 'nsec3ParamFlagsMustBeZero';
  return validNsec3Salt(fields.salt ?? '') ? null : 'invalidNsec3Salt';
}

function validateNaptr(fields: Fields): MessageKey | null {
  if (!fields.replacement?.endsWith('.')) return 'targetNeedsFqdn';
  if (!/^[A-Za-z0-9]*$/.test(fields.flags ?? '')) return 'naptrFlagsInvalid';
  if (['flags', 'service', 'regexp'].some(key => new TextEncoder().encode(fields[key] ?? '').length > 255)) {
    return 'invalidCharacterStringLength';
  }
  if ((fields.regexp ?? '') !== '' && fields.replacement !== '.') {
    return 'naptrSubstitutionExclusive';
  }
  return null;
}

function validateDsDigest(fields: Fields): MessageKey | null {
  const digest = fields.digest ?? '';
  if (!isEvenHex(digest)) return 'invalidDsDigest';
  const expected = DS_DIGEST_BYTES[fields.digestType ?? ''];
  return expected && digest.length !== expected * 2 ? 'invalidDsDigestLength' : null;
}

function validateCds(fields: Fields): MessageKey | null {
  const isDelete = fields.keyTag === '0' && fields.algorithm === '0' && fields.digestType === '0' && ['0', '00'].includes(fields.digest ?? '');
  if (isDelete) return null;
  if (fields.algorithm === '0' || fields.digestType === '0') return 'invalidCdsDeleteSignal';
  return validateDsDigest(fields);
}

function validateDnskey(fields: Fields): MessageKey | null {
  if (fields.protocol !== '3') return 'dnskeyProtocolMustBe3';
  return validBase64(fields.publicKey ?? '') ? null : 'invalidBase64';
}

function validateCdnskey(fields: Fields): MessageKey | null {
  const isDelete = fields.flags === '0' && fields.protocol === '3' && fields.algorithm === '0' && ['0', 'AA=='].includes(fields.publicKey ?? '');
  if (isDelete) return null;
  if (fields.algorithm === '0') return 'invalidCdnskeyDeleteSignal';
  return validateDnskey(fields);
}

function validateCert(fields: Fields): MessageKey | null {
  const certType = fields.certificateType?.toUpperCase() ?? '';
  if (!CERT_TYPES.has(certType) && (!/^\d+$/.test(certType) || Number(certType) > 65_535)) {
    return 'invalidCertType';
  }
  return validBase64(fields.certificate ?? '') ? null : 'invalidCertData';
}

function validateHexWithLength(
  raw: string,
  expectedBytes: number | undefined,
  lengthError: MessageKey,
  minHexLen = 0,
): MessageKey | null {
  if (!isEvenHex(raw)) return 'invalidHexData';
  if (raw.length < minHexLen || (expectedBytes !== undefined && raw.length !== expectedBytes * 2)) {
    return lengthError;
  }
  return null;
}

const PRE_NUMERIC_VALIDATORS: Record<string, FieldValidator> = {
  A: fields => (validIpv4(fields.address ?? '') ? null : 'invalidIpv4'),
  AAAA: fields => (validIpv6(fields.address ?? '') ? null : 'invalidIpv6'),
  NS: requireFqdn('target'),
  CNAME: requireFqdn('target'),
  PTR: requireFqdn('target'),
  DNAME: requireFqdn('target'),
  MD: requireFqdn('target'),
  MF: requireFqdn('target'),
  MB: requireFqdn('target'),
  MG: requireFqdn('target'),
  MR: requireFqdn('target'),
  MINFO: fields => (fields.mailboxName?.endsWith('.') && fields.errorMailboxName?.endsWith('.') ? null : 'targetNeedsFqdn'),
  MX: requireFqdn('exchange'),
  AFSDB: requireFqdn('hostname'),
  RT: requireFqdn('intermediateHost'),
  X25: fields => (/^[0-9]{4,255}$/.test(fields.address ?? '') ? null : 'invalidX25Address'),
  WKS: validateWks,
  ISDN: validateIsdn,
  TXT: validateTxt,
  SRV: requireFqdn('target'),
  SVCB: fields => (fields.target === '.' || fields.target?.endsWith('.') ? null : 'targetNeedsFqdn'),
  HTTPS: fields => (fields.target === '.' || fields.target?.endsWith('.') ? null : 'targetNeedsFqdn'),
  NSEC: validateNsec,
  NSEC3: validateNsec3,
  NSEC3PARAM: validateNsec3Param,
  NAPTR: validateNaptr,
};

const POST_NUMERIC_VALIDATORS: Record<string, FieldValidator> = {
  DS: validateDsDigest,
  CDS: validateCds,
  DNSKEY: validateDnskey,
  CDNSKEY: validateCdnskey,
  CERT: validateCert,
  OPENPGPKEY: fields => (validBase64(fields.publicKey ?? '') ? null : 'invalidOpenPgpKey'),
  URI: fields => (validUriTarget(fields.uriTarget ?? '') ? null : 'invalidUriTarget'),
  ZONEMD: fields => validateHexWithLength(fields.digest ?? '', ZONEMD_DIGEST_BYTES[fields.hashAlgorithm ?? ''], 'invalidZonemdDigestLength', 24),
  SSHFP: fields => validateHexWithLength(fields.fingerprint ?? '', SSHFP_DIGEST_BYTES[fields.fingerprintType ?? ''], 'invalidFingerprintLength'),
  TLSA: fields => validateHexWithLength(fields.associationData ?? '', TLSA_DIGEST_BYTES[fields.matchingType ?? ''], 'invalidAssociationDataLength'),
  SMIMEA: fields => validateHexWithLength(fields.associationData ?? '', TLSA_DIGEST_BYTES[fields.matchingType ?? ''], 'invalidAssociationDataLength'),
};

function validateNumericFields(normalizedType: string, fields: Fields): MessageKey | null {
  const schema = RECORD_INPUTS[normalizedType as RecordType];
  for (const field of schema?.fields ?? []) {
    if (!field.numeric) continue;
    const value = fields[field.key] ?? '';
    const numeric = Number(value);
    if (!/^\d+$/.test(value) || !Number.isSafeInteger(numeric) || numeric < field.numeric.min || numeric > field.numeric.max) {
      return 'invalidRecordNumber';
    }
  }
  return null;
}

function validateGenericRdataSyntax(normalizedType: string, fields: Fields): MessageKey | null {
  if (!GENERIC_MNEMONIC_TYPES.has(normalizedType) && !normalizedType.startsWith('TYPE')) return null;
  const trimmed = fields.rdata?.trim();
  if (!trimmed?.startsWith('\\#')) return null;
  const match = /^\\#\s+(\d+)\s*([\da-f]*)$/i.exec(trimmed);
  return !match || Number(match[1]) * 2 !== match[2].length ? 'invalidGenericRdata' : null;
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

  const rdataError =
    PRE_NUMERIC_VALIDATORS[normalizedType]?.(input.fields)
    ?? validateNumericFields(normalizedType, input.fields)
    ?? POST_NUMERIC_VALIDATORS[normalizedType]?.(input.fields)
    ?? validateGenericRdataSyntax(normalizedType, input.fields);

  return rdataError ? { field: 'rdata', message: rdataError } : null;
}
