import type { MessageKey } from '../i18n/I18nProvider';

export const RECORD_TYPES = ['A', 'AAAA', 'NS', 'CNAME', 'PTR', 'MX', 'AFSDB', 'TXT', 'SRV', 'CAA', 'DS', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'SVCB', 'HTTPS', 'NSEC3PARAM', 'HINFO', 'DNAME', 'NAPTR', 'CERT', 'SSHFP', 'TLSA', 'SMIMEA', 'CDS', 'CDNSKEY', 'OPENPGPKEY', 'ZONEMD', 'URI', 'RP', 'X25', 'ISDN', 'RT', 'LOC', 'CSYNC', 'WKS', 'MD', 'MF', 'MB', 'MG', 'MR', 'MINFO'] as const;
// The managed-zone contract is deliberately IN-only. Advertising CH/HS here
// invites an operation the API will correctly reject.
export const RECORD_CLASSES = ['IN'] as const;

export type RecordType = (typeof RECORD_TYPES)[number];

export interface RecordInputSpec {
  placeholder: string;
  hint: MessageKey;
  fields: readonly RecordInputField[];
}

export interface RecordInputField {
  key: string;
  label: MessageKey;
  placeholder: string;
  numeric?: { min: number; max: number };
  required?: boolean;
}

const field = (key: string, label: MessageKey, placeholder: string, numeric?: { min: number; max: number }): RecordInputField => ({ key, label, placeholder, numeric });
const single = (key: string, label: MessageKey, placeholder: string): readonly RecordInputField[] => [field(key, label, placeholder)];

export const RECORD_INPUTS: Record<RecordType, RecordInputSpec> = {
  A: { placeholder: '192.0.2.10', hint: 'rdataHintA', fields: single('address', 'address', '192.0.2.10') },
  AAAA: { placeholder: '2001:db8::10', hint: 'rdataHintAAAA', fields: single('address', 'address', '2001:db8::10') },
  NS: { placeholder: 'ns1.example.com.', hint: 'rdataHintNS', fields: single('target', 'target', 'ns1.example.com.') },
  CNAME: { placeholder: 'target.example.com.', hint: 'rdataHintCNAME', fields: single('target', 'target', 'target.example.com.') },
  PTR: { placeholder: 'host.example.com.', hint: 'rdataHintPTR', fields: single('target', 'target', 'host.example.com.') },
  MX: { placeholder: '10 mail.example.com.', hint: 'rdataHintMX', fields: [field('preference', 'preference', '10', { min: 0, max: 65535 }), field('exchange', 'exchange', 'mail.example.com.')] },
  AFSDB: { placeholder: '1 afsdb.example.com.', hint: 'rdataHintAFSDB', fields: [field('subtype', 'afsdbSubtype', '1', { min: 0, max: 65535 }), field('hostname', 'target', 'afsdb.example.com.')] },
  X25: { placeholder: '311061700956', hint: 'rdataHintX25', fields: [field('address', 'x25Address', '311061700956')] },
  ISDN: { placeholder: '"150862028003217" "004"', hint: 'rdataHintISDN', fields: [field('address', 'isdnAddress', '150862028003217'), { ...field('subaddress', 'isdnSubaddress', '004'), required: false }] },
  RT: { placeholder: '2 relay.example.com.', hint: 'rdataHintRT', fields: [field('preference', 'preference', '2', { min: 0, max: 65535 }), field('intermediateHost', 'intermediateHost', 'relay.example.com.')] },
  TXT: { placeholder: 'verification=value', hint: 'rdataHintTXT', fields: single('text', 'text', 'verification=value') },
  SRV: { placeholder: '10 5 5060 sip.example.com.', hint: 'rdataHintSRV', fields: [field('priority', 'priority', '10', { min: 0, max: 65535 }), field('weight', 'weight', '5', { min: 0, max: 65535 }), field('port', 'port', '5060', { min: 0, max: 65535 }), field('target', 'target', 'sip.example.com.')] },
  CAA: { placeholder: '0 issue "letsencrypt.org"', hint: 'rdataHintCAA', fields: [field('flags', 'flags', '0', { min: 0, max: 255 }), field('tag', 'tag', 'issue'), field('value', 'value', 'letsencrypt.org')] },
  DS: { placeholder: '38696 8 2 683D2D0ACB8C9B712A1948B27F741219298D0A450D612C483AF444A4C0FB2B16', hint: 'rdataHintDS', fields: [field('keyTag', 'keyTag', '38696', { min: 0, max: 65535 }), field('algorithm', 'algorithm', '8', { min: 0, max: 255 }), field('digestType', 'digestType', '2', { min: 0, max: 255 }), field('digest', 'digest', '683D2D0A…')] },
  DNSKEY: { placeholder: '257 3 8 <base64-public-key>', hint: 'rdataHintDNSKEY', fields: [field('flags', 'flags', '257', { min: 0, max: 65535 }), field('protocol', 'protocol', '3', { min: 0, max: 255 }), field('algorithm', 'algorithm', '8', { min: 0, max: 255 }), field('publicKey', 'publicKey', 'base64…')] },
  RRSIG: { placeholder: 'A 8 2 300 20261201000000 20261001000000 12345 example.com. <base64-signature>', hint: 'rdataHintRRSIG', fields: single('rdata', 'rdata', 'A 8 2 300 20261201000000 20261001000000 12345 example.com. …') },
  NSEC: { placeholder: 'next.example.com. A NS SOA RRSIG NSEC', hint: 'rdataHintNSEC', fields: [field('nextName', 'nsecNextName', 'next.example.com.'), field('typesPresent', 'nsecTypesPresent', 'A NS SOA RRSIG NSEC TYPE65400')] },
  NSEC3: { placeholder: '1 0 0 - 00000000000000000000000000000000 A NS', hint: 'rdataHintNSEC3', fields: [field('algorithm', 'nsec3Algorithm', '1', { min: 0, max: 255 }), field('flags', 'nsec3Flags', '0', { min: 0, max: 1 }), field('iterations', 'nsec3Iterations', '0', { min: 0, max: 65535 }), field('salt', 'nsec3Salt', '-'), field('nextHash', 'nsec3NextHash', '32 base32hex characters for SHA-1'), { ...field('typesPresent', 'nsec3TypesPresent', 'A NS SOA RRSIG NSEC3 TYPE65400'), required: false }] },
  SVCB: { placeholder: '1 . alpn=h2,h3 port=443', hint: 'rdataHintSVCB', fields: [field('priority', 'priority', '1', { min: 0, max: 65535 }), field('target', 'target', '. or svc.example.com.'), { ...field('params', 'svcParams', 'alpn=h2,h3 port=443'), required: false }] },
  HTTPS: { placeholder: '1 . alpn=h2,h3 port=443', hint: 'rdataHintHTTPS', fields: [field('priority', 'priority', '1', { min: 0, max: 65535 }), field('target', 'target', '. or svc.example.com.'), { ...field('params', 'svcParams', 'alpn=h2,h3 port=443'), required: false }] },
  NSEC3PARAM: { placeholder: '1 0 0 -', hint: 'rdataHintNSEC3PARAM', fields: [field('algorithm', 'nsec3Algorithm', '1', { min: 0, max: 255 }), field('flags', 'flags', '0', { min: 0, max: 255 }), field('iterations', 'nsec3Iterations', '0', { min: 0, max: 65535 }), field('salt', 'nsec3Salt', '-')] },
  HINFO: { placeholder: '"x86_64" "Linux"', hint: 'rdataHintHINFO', fields: [field('cpu', 'cpu', 'x86_64'), field('os', 'os', 'Linux')] },
  DNAME: { placeholder: 'target.example.com.', hint: 'rdataHintDNAME', fields: single('target', 'target', 'target.example.com.') },
  NAPTR: { placeholder: '100 10 "s" "SIP+D2U" "" sip.example.com.', hint: 'rdataHintNAPTR', fields: [field('order', 'order', '100', { min: 0, max: 65535 }), field('preference', 'preference', '10', { min: 0, max: 65535 }), { ...field('flags', 'flags', 's'), required: false }, { ...field('service', 'service', 'SIP+D2U'), required: false }, { ...field('regexp', 'regexp', 'or an empty string'), required: false }, field('replacement', 'replacement', 'sip.example.com.')] },
  CERT: { placeholder: 'PKIX 38696 8 <Base64 certificate>', hint: 'rdataHintCERT', fields: [field('certificateType', 'certificateType', 'PKIX or 1'), field('keyTag', 'keyTag', '38696', { min: 0, max: 65535 }), field('algorithm', 'algorithm', '8', { min: 0, max: 255 }), field('certificate', 'certificate', 'Base64 certificate or CRL')] },
  SSHFP: { placeholder: '4 2 <SHA-256 fingerprint hex>', hint: 'rdataHintSSHFP', fields: [field('algorithm', 'algorithm', '4', { min: 0, max: 255 }), field('fingerprintType', 'fingerprintType', '2', { min: 0, max: 255 }), field('fingerprint', 'fingerprint', 'A1B2…')] },
  TLSA: { placeholder: '3 1 1 <SHA-256 association hex>', hint: 'rdataHintTLSA', fields: [field('usage', 'usage', '3', { min: 0, max: 255 }), field('selector', 'selector', '1', { min: 0, max: 255 }), field('matchingType', 'matchingType', '1', { min: 0, max: 255 }), field('associationData', 'associationData', 'A1B2…')] },
  SMIMEA: { placeholder: '3 1 1 <SHA-256 association hex>', hint: 'rdataHintSMIMEA', fields: [field('usage', 'usage', '3', { min: 0, max: 255 }), field('selector', 'selector', '1', { min: 0, max: 255 }), field('matchingType', 'matchingType', '1', { min: 0, max: 255 }), field('associationData', 'associationData', 'A1B2…')] },
  CDS: { placeholder: '38696 8 2 <digest hex> or 0 0 0 0', hint: 'rdataHintCDS', fields: [field('keyTag', 'keyTag', '38696', { min: 0, max: 65535 }), field('algorithm', 'algorithm', '8', { min: 0, max: 255 }), field('digestType', 'digestType', '2', { min: 0, max: 255 }), field('digest', 'digest', '683D2D0A… or 0 for delete')] },
  CDNSKEY: { placeholder: '257 3 8 <base64-public-key> or 0 3 0 0', hint: 'rdataHintCDNSKEY', fields: [field('flags', 'flags', '257', { min: 0, max: 65535 }), field('protocol', 'protocol', '3', { min: 0, max: 255 }), field('algorithm', 'algorithm', '8', { min: 0, max: 255 }), field('publicKey', 'publicKey', 'base64… or 0 for delete')] },
  OPENPGPKEY: { placeholder: '<Base64 transferable public key>', hint: 'rdataHintOPENPGPKEY', fields: single('publicKey', 'openPgpPublicKey', 'Base64 public key; ASCII armor is not accepted') },
  ZONEMD: { placeholder: '20 1 1 <48-byte SHA-384 digest>', hint: 'rdataHintZONEMD', fields: [field('serial', 'zonemdSerial', '20', { min: 0, max: 4_294_967_295 }), field('scheme', 'zonemdScheme', '1', { min: 0, max: 255 }), field('hashAlgorithm', 'zonemdHashAlgorithm', '1', { min: 0, max: 255 }), field('digest', 'zonemdDigest', '96 hexadecimal characters for SHA-384')] },
  URI: { placeholder: '10 1 "https://example.com/path"', hint: 'rdataHintURI', fields: [field('priority', 'priority', '10', { min: 0, max: 65535 }), field('weight', 'weight', '1', { min: 0, max: 65535 }), field('uriTarget', 'uriTarget', 'https://example.com/path')] },
  RP: { placeholder: 'hostmaster.example.com. contact.example.com.', hint: 'rdataHintRP', fields: [field('mailboxName', 'mailboxName', 'hostmaster.example.com. or .'), field('txtName', 'txtName', 'contact.example.com. or .')] },
  LOC: { placeholder: '42 21 54 N 71 6 18 W -24m 1m 10000m 10m', hint: 'rdataHintLOC', fields: [field('latitudeDegrees', 'latitudeDegrees', '42', { min: 0, max: 90 }), field('latitudeMinutes', 'latitudeMinutes', '21', { min: 0, max: 59 }), field('latitudeSeconds', 'latitudeSeconds', '54.000'), field('latitudeDirection', 'latitudeDirection', 'N or S'), field('longitudeDegrees', 'longitudeDegrees', '71', { min: 0, max: 180 }), field('longitudeMinutes', 'longitudeMinutes', '6', { min: 0, max: 59 }), field('longitudeSeconds', 'longitudeSeconds', '18.000'), field('longitudeDirection', 'longitudeDirection', 'E or W'), field('altitude', 'altitude', '-24.00m'), field('size', 'size', '1.00m'), field('horizontalPrecision', 'horizontalPrecision', '10000.00m'), field('verticalPrecision', 'verticalPrecision', '10.00m')] },
  CSYNC: { placeholder: '66 3 A NS AAAA', hint: 'rdataHintCSYNC', fields: [field('serial', 'csyncSerial', '66', { min: 0, max: 4_294_967_295 }), field('flags', 'csyncFlags', '3', { min: 0, max: 3 }), field('typesPresent', 'csyncTypesPresent', 'A NS AAAA')] },
  WKS: { placeholder: '192.0.2.25 TCP SMTP HTTP domain', hint: 'rdataHintWKS', fields: [field('address', 'address', '192.0.2.25'), field('protocol', 'protocol', 'TCP or 6'), { ...field('services', 'wksServices', 'SMTP HTTP domain or 25 80 53'), required: false }] },
  MD: { placeholder: 'mail.example.com.', hint: 'rdataHintLegacyMailbox', fields: single('target', 'target', 'mail.example.com. or .') },
  MF: { placeholder: 'mail.example.com.', hint: 'rdataHintLegacyMailbox', fields: single('target', 'target', 'mail.example.com. or .') },
  MB: { placeholder: 'mailbox.example.com.', hint: 'rdataHintLegacyMailbox', fields: single('target', 'target', 'mailbox.example.com. or .') },
  MG: { placeholder: 'member.example.com.', hint: 'rdataHintLegacyMailbox', fields: single('target', 'target', 'member.example.com. or .') },
  MR: { placeholder: 'new-name.example.com.', hint: 'rdataHintLegacyMailbox', fields: single('target', 'target', 'new-name.example.com. or .') },
  MINFO: { placeholder: 'hostmaster.example.com. errors.example.com.', hint: 'rdataHintMINFO', fields: [field('mailboxName', 'minfoResponsibleMailbox', 'hostmaster.example.com. or .'), field('errorMailboxName', 'minfoErrorMailbox', 'errors.example.com. or .')] },
};

type FieldDecoder = (rdata: string) => Record<string, string> | null;

function decodeSingleNameWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  const decoded = wire && decodeUncompressedNameAt(wire);
  return wire && decoded && decoded.next === wire.length ? { target: decoded.name } : null;
}

function decodeMinfoWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  const first = wire && decodeUncompressedNameAt(wire);
  const second = wire && first && decodeUncompressedNameAt(wire, first.next);
  return wire && first && second?.next === wire.length
    ? { mailboxName: first.name, errorMailboxName: second.name }
    : null;
}

function decodeWksWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 5) return null;
  const services: string[] = [];
  for (let octet = 5; octet < wire.length; octet += 1) {
    for (let bit = 0; bit < 8; bit += 1) {
      if ((wire[octet] & (0x80 >> bit)) !== 0) services.push(String((octet - 5) * 8 + bit));
    }
  }
  return { address: Array.from(wire.subarray(0, 4)).join('.'), protocol: String(wire[4]), services: services.join(' ') };
}

function decodeRtWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  const intermediateHost = wire && wire.length >= 3 ? decodeUncompressedName(wire.subarray(2)) : null;
  return wire && intermediateHost ? { preference: String((wire[0] << 8) | wire[1]), intermediateHost } : null;
}

function decodeIsdnWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 2 || wire[0] === 0 || wire[0] + 1 > wire.length) return null;
  const addressEnd = wire[0] + 1;
  const addressBytes = wire.subarray(1, addressEnd);
  if (!addressBytes.every(byte => byte <= 0x7f)) return null;
  if (addressEnd === wire.length) return { address: String.fromCharCode(...addressBytes), subaddress: '' };
  if (addressEnd + 1 < wire.length && wire[addressEnd] > 0 && addressEnd + 1 + wire[addressEnd] === wire.length) {
    const subaddressBytes = wire.subarray(addressEnd + 1);
    if (subaddressBytes.every(byte => byte < 128)) {
      return { address: String.fromCharCode(...addressBytes), subaddress: String.fromCharCode(...subaddressBytes) };
    }
  }
  return null;
}

function decodeCsyncWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 9) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  const types = decodeTypeBitmap(wire, 6);
  const flags = view.getUint16(4);
  return types?.length && flags <= 3 ? { serial: String(view.getUint32(0)), flags: String(flags), typesPresent: types.join(' ') } : null;
}

function decodeNsec3ParamWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 5 || wire[4] !== wire.length - 5) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  return { algorithm: String(wire[0]), flags: String(wire[1]), iterations: String(view.getUint16(2)), salt: wire[4] ? bytesToHex(wire.subarray(5)) : '-' };
}

function decodeZonemdWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 18) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  return { serial: String(view.getUint32(0)), scheme: String(wire[4]), hashAlgorithm: String(wire[5]), digest: bytesToHex(wire.subarray(6)) };
}

function decodeDnameWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  const target = wire && decodeUncompressedName(wire);
  return target ? { target } : null;
}

function decodeOpenPgpKeyWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  return wire ? { publicKey: encodeBase64(wire) } : null;
}

function decodeUriWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 5 || !wire.subarray(4).every(byte => byte < 128)) return null;
  return { priority: String((wire[0] << 8) | wire[1]), weight: String((wire[2] << 8) | wire[3]), uriTarget: new TextDecoder().decode(wire.subarray(4)) };
}

function decodeLocText(rdata: string): Record<string, string> | null {
  const values = rdata.trim().split(/\s+/);
  const readAngle = (start: number, directions: string): [Record<string, string>, number] | null => {
    const degrees = values[start];
    if (degrees === undefined) return null;
    let minutes = '0';
    let seconds = '0';
    let directionAt = start + 1;
    const directionPattern = new RegExp(`^[${directions}]$`, 'i');
    if (!directionPattern.test(values[directionAt] ?? '')) {
      minutes = values[directionAt++];
      if (!directionPattern.test(values[directionAt] ?? '')) seconds = values[directionAt++];
    }
    const direction = values[directionAt];
    if (!directionPattern.test(direction ?? '')) return null;
    return [{ degrees, minutes, seconds, direction: direction.toUpperCase() }, directionAt + 1];
  };
  const lat = readAngle(0, 'NS');
  const lon = lat && readAngle(lat[1], 'EW');
  if (!lat || !lon || !values[lon[1]]) return null;
  return {
    latitudeDegrees: lat[0].degrees, latitudeMinutes: lat[0].minutes, latitudeSeconds: lat[0].seconds, latitudeDirection: lat[0].direction,
    longitudeDegrees: lon[0].degrees, longitudeMinutes: lon[0].minutes, longitudeSeconds: lon[0].seconds, longitudeDirection: lon[0].direction,
    altitude: values[lon[1]], size: values[lon[1] + 1] ?? '1m', horizontalPrecision: values[lon[1] + 2] ?? '10000m', verticalPrecision: values[lon[1] + 3] ?? '10m',
  };
}

const WIRE_DECODERS: Partial<Record<RecordType, FieldDecoder>> = {
  MD: decodeSingleNameWire,
  MF: decodeSingleNameWire,
  MB: decodeSingleNameWire,
  MG: decodeSingleNameWire,
  MR: decodeSingleNameWire,
  MINFO: decodeMinfoWire,
  WKS: decodeWksWire,
  RT: decodeRtWire,
  ISDN: decodeIsdnWire,
  CSYNC: decodeCsyncWire,
  NSEC3PARAM: decodeNsec3ParamWire,
  NSEC3: decodeNsec3Wire,
  NSEC: decodeNsecWire,
  ZONEMD: decodeZonemdWire,
  DNAME: decodeDnameWire,
  LOC: decodeLocWire,
  NAPTR: decodeNaptrWire,
  CERT: decodeCertWire,
  CDS: decodeCdsWire,
  CDNSKEY: decodeCdnskeyWire,
  OPENPGPKEY: decodeOpenPgpKeyWire,
  URI: decodeUriWire,
};

const TEXT_DECODERS: Partial<Record<RecordType, FieldDecoder>> = {
  MD: rdata => ({ target: rdata.trim() }),
  MF: rdata => ({ target: rdata.trim() }),
  MB: rdata => ({ target: rdata.trim() }),
  MG: rdata => ({ target: rdata.trim() }),
  MR: rdata => ({ target: rdata.trim() }),
  MINFO: rdata => {
    const [mailboxName = '', errorMailboxName = ''] = rdata.trim().split(/\s+/);
    return { mailboxName, errorMailboxName };
  },
  WKS: rdata => {
    const [address = '', protocol = '', ...services] = rdata.trim().split(/\s+/);
    return { address, protocol, services: services.join(' ') };
  },
  ISDN: rdata => {
    const match = /^"((?:[^"\\]|\\.)*)"(?:\s+"((?:[^"\\]|\\.)*)")?$/.exec(rdata.trim());
    return match ? { address: unescapeNaptrString(match[1]), subaddress: match[2] === undefined ? '' : unescapeNaptrString(match[2]) } : null;
  },
  CSYNC: rdata => {
    const values = rdata.trim().split(/\s+/);
    return values.length >= 3 ? { serial: values[0], flags: values[1], typesPresent: values.slice(2).join(' ') } : null;
  },
  NSEC3PARAM: rdata => {
    const values = rdata.trim().split(/\s+/);
    return values.length === 4 ? { algorithm: values[0], flags: values[1], iterations: values[2], salt: values[3] } : null;
  },
  NSEC3: rdata => {
    const values = rdata.trim().split(/\s+/);
    return values.length >= 5 ? { algorithm: values[0], flags: values[1], iterations: values[2], salt: values[3], nextHash: values[4], typesPresent: values.slice(5).join(' ') } : null;
  },
  NSEC: rdata => {
    const match = /^(\S+)\s+(.+)$/.exec(rdata.trim());
    return match ? { nextName: match[1], typesPresent: match[2].trim().replace(/\s+/g, ' ') } : null;
  },
  ZONEMD: rdata => {
    const values = rdata.trim().split(/\s+/);
    return values.length >= 4 ? { serial: values[0], scheme: values[1], hashAlgorithm: values[2], digest: values.slice(3).join('') } : null;
  },
  LOC: decodeLocText,
  CERT: rdata => {
    const values = rdata.trim().split(/\s+/);
    return values.length >= 4 ? { certificateType: values[0], keyTag: values[1], algorithm: values[2], certificate: values.slice(3).join('') } : null;
  },
  NAPTR: rdata => {
    const match = /^(\d+)\s+(\d+)\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"\s+(\S+)$/.exec(rdata.trim());
    return match ? { order: match[1], preference: match[2], flags: unescapeNaptrString(match[3]), service: unescapeNaptrString(match[4]), regexp: unescapeNaptrString(match[5]), replacement: match[6] } : null;
  },
  SVCB: rdata => {
    const match = /^(\d+)\s+(\S+)(?:\s+(.*))?$/.exec(rdata.trim());
    return match ? { priority: match[1], target: match[2], params: match[3] ?? '' } : null;
  },
  HTTPS: rdata => {
    const match = /^(\d+)\s+(\S+)(?:\s+(.*))?$/.exec(rdata.trim());
    return match ? { priority: match[1], target: match[2], params: match[3] ?? '' } : null;
  },
  CAA: rdata => {
    const match = /^(\d+)\s+(\S+)\s+(?:"((?:[^"\\]|\\.)*)"|(.*))$/.exec(rdata.trim());
    return match ? { flags: match[1], tag: match[2], value: (match[3] ?? match[4] ?? '').replace(/\\(["\\])/g, '$1') } : null;
  },
  HINFO: rdata => {
    const match = /^"((?:[^"\\]|\\.)*)"\s+"((?:[^"\\]|\\.)*)"$/.exec(rdata.trim());
    return match ? { cpu: match[1].replace(/\\(["\\])/g, '$1'), os: match[2].replace(/\\(["\\])/g, '$1') } : null;
  },
  URI: rdata => {
    const match = /^(\d+)\s+(\d+)\s+"((?:[^"\\]|\\.)*)"$/.exec(rdata.trim());
    return match ? { priority: match[1], weight: match[2], uriTarget: unescapeUriTarget(match[3]) } : null;
  },
};

export function decodeRecordFields(type: RecordType, rdata: string): Record<string, string> {
  if (rdata.trim().startsWith('\\#')) {
    const decoded = WIRE_DECODERS[type]?.(rdata);
    if (decoded) return decoded;
  }
  const textDecoded = TEXT_DECODERS[type]?.(rdata);
  if (textDecoded) return textDecoded;
  const fields = RECORD_INPUTS[type].fields;
  if (fields.length === 1) return { [fields[0].key]: rdata };
  const values = rdata.trim().split(/\s+/);
  return Object.fromEntries(fields.map((item, index) => [item.key, values[index] ?? '']));
}

function decodeGenericRdata(value: string): Uint8Array | null {
  const match = /^\\#\s+(\d+)(?:\s+([\da-f]*))?$/i.exec(value.trim());
  if (!match || Number(match[1]) > 65_535 || (Number(match[1]) === 0 && match[2])) return null;
  const hex = match[2] ?? '';
  if (hex.length % 2 !== 0 || hex.length !== Number(match[1]) * 2) return null;
  return Uint8Array.from(hex.match(/../g) ?? [], byte => Number.parseInt(byte, 16));
}

function decodeUncompressedNameAt(wire: Uint8Array, start = 0): { name: string; next: number } | null {
  const labels: string[] = [];
  let offset = start;
  while (offset < wire.length) {
    const length = wire[offset++];
    if (length === 0) return { name: labels.length ? `${labels.join('.')}.` : '.', next: offset };
    if (length > 63 || offset + length > wire.length) return null;
    try {
      const label = new TextDecoder('utf-8', { fatal: true }).decode(wire.subarray(offset, offset + length));
      if (!label || label.includes('.')) return null;
      labels.push(label);
    } catch {
      return null;
    }
    offset += length;
  }
  return null;
}

function decodeUncompressedName(wire: Uint8Array): string | null {
  const decoded = decodeUncompressedNameAt(wire);
  return decoded?.next === wire.length ? decoded.name : null;
}

function decodeLocWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length !== 16 || wire[0] !== 0) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  const angle = (encoded: number, positive: string, negative: string) => {
    const delta = encoded - 0x80000000;
    const absolute = Math.abs(delta);
    const degrees = Math.floor(absolute / 3_600_000);
    const remaining = absolute - degrees * 3_600_000;
    const minutes = Math.floor(remaining / 60_000);
    const millis = remaining - minutes * 60_000;
    const seconds = (millis / 1000).toFixed(3).replace(/(?:\.0+|(?:(\.\d*?)0+))$/, '$1');
    return { degrees: String(degrees), minutes: String(minutes), seconds, direction: delta < 0 ? negative : positive };
  };
  const measure = (centimeters: number) => `${(centimeters / 100).toFixed(2).replace(/\.00$/, '').replace(/(\.\d)0$/, '$1')}m`;
  const precision = (value: number) => measure((value >> 4) * (10 ** (value & 0x0f)));
  const latitude = angle(view.getUint32(4), 'N', 'S');
  const longitude = angle(view.getUint32(8), 'E', 'W');
  return {
    latitudeDegrees: latitude.degrees, latitudeMinutes: latitude.minutes, latitudeSeconds: latitude.seconds, latitudeDirection: latitude.direction,
    longitudeDegrees: longitude.degrees, longitudeMinutes: longitude.minutes, longitudeSeconds: longitude.seconds, longitudeDirection: longitude.direction,
    altitude: measure(view.getUint32(12) - 10_000_000), size: precision(wire[1]), horizontalPrecision: precision(wire[2]), verticalPrecision: precision(wire[3]),
  };
}

const dnssecTypeCodes: Record<string, number> = {
  A: 1, MD: 3, MF: 4, NS: 2, MB: 7, MG: 8, MR: 9, WKS: 11, CNAME: 5, SOA: 6, RP: 17, PTR: 12, HINFO: 13, MINFO: 14, MX: 15, AFSDB: 18, X25: 19, ISDN: 20, RT: 21, TXT: 16, LOC: 29, AAAA: 28, CSYNC: 62,
  SRV: 33, NAPTR: 35, CERT: 37, DNAME: 39, DS: 43, SSHFP: 44, RRSIG: 46, NSEC: 47,
  DNSKEY: 48, NSEC3: 50, NSEC3PARAM: 51, TLSA: 52, SMIMEA: 53, CDS: 59, CDNSKEY: 60,
  OPENPGPKEY: 61, ZONEMD: 63, SVCB: 64, HTTPS: 65, URI: 256, CAA: 257,
};
const dnssecTypeNames = new Map(Object.entries(dnssecTypeCodes).map(([name, code]) => [code, name]));

export function isSupportedDnssecBitmapType(value: string): boolean {
  const type = value.toUpperCase();
  if (Object.hasOwn(dnssecTypeCodes, type)) return true;
  const match = /^TYPE(\d{1,5})$/.exec(type);
  if (!match) return false;
  const code = Number(match[1]);
  return code <= 65_535 && code !== 41 && code !== 255;
}

function decodeNsecWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire) return null;
  let offset = 0;
  const labels: string[] = [];
  let nameTerminated = false;
  while (offset < wire.length) {
    const length = wire[offset++];
    if (length === 0) { nameTerminated = true; break; }
    if (length > 63 || offset + length > wire.length) return null;
    try {
      const label = new TextDecoder('utf-8', { fatal: true }).decode(wire.subarray(offset, offset + length));
      if (!label || label.includes('.')) return null;
      labels.push(label);
    } catch { return null; }
    offset += length;
  }
  if (!nameTerminated) return null;
  const types = decodeTypeBitmap(wire, offset);
  return types?.length ? { nextName: `${labels.join('.')}.`, typesPresent: types.join(' ') } : null;
}

function decodeTypeBitmap(wire: Uint8Array, start: number): string[] | null {
  let offset = start;
  const types: string[] = [];
  let previousWindow = -1;
  while (offset < wire.length) {
    if (offset + 2 > wire.length) return null;
    const window = wire[offset++];
    const length = wire[offset++];
    if (window <= previousWindow || length < 1 || length > 32 || offset + length > wire.length || wire[offset + length - 1] === 0) return null;
    for (let byteIndex = 0; byteIndex < length; byteIndex += 1) {
      for (let bit = 0; bit < 8; bit += 1) {
        if (wire[offset + byteIndex] & (0x80 >> bit)) {
          const code = window * 256 + byteIndex * 8 + bit;
          types.push(dnssecTypeNames.get(code) ?? `TYPE${code}`);
        }
      }
    }
    offset += length;
    previousWindow = window;
  }
  return types;
}

function decodeNsec3Wire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 6) return null;
  if (wire[1] & ~1) return null;
  const saltLength = wire[4];
  const hashLengthOffset = 5 + saltLength;
  if (hashLengthOffset >= wire.length) return null;
  const hashLength = wire[hashLengthOffset];
  const bitmapOffset = hashLengthOffset + 1 + hashLength;
  if (!hashLength || bitmapOffset > wire.length) return null;
  if (wire[0] === 1 && hashLength !== 20) return null;
  const nextHash = encodeBase32Hex(wire.subarray(hashLengthOffset + 1, bitmapOffset));
  const types = decodeTypeBitmap(wire, bitmapOffset);
  if (!types) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  return {
    algorithm: String(wire[0]),
    flags: String(wire[1]),
    iterations: String(view.getUint16(2)),
    salt: saltLength ? bytesToHex(wire.subarray(5, hashLengthOffset)) : '-',
    nextHash,
    typesPresent: types.join(' '),
  };
}

function encodeBase32Hex(bytes: Uint8Array): string {
  const alphabet = '0123456789ABCDEFGHIJKLMNOPQRSTUV';
  let accumulator = 0;
  let bits = 0;
  let output = '';
  for (const byte of bytes) {
    accumulator = (accumulator << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      output += alphabet[(accumulator >> bits) & 31];
      accumulator &= (1 << bits) - 1;
    }
  }
  if (bits) output += alphabet[(accumulator << (5 - bits)) & 31];
  return output;
}

function decodeNaptrWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 8) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  let offset = 4;
  const readCharacterString = (): string | null => {
    if (offset >= wire.length) return null;
    const length = wire[offset++];
    if (offset + length > wire.length) return null;
    try {
      const value = new TextDecoder('utf-8', { fatal: true }).decode(wire.subarray(offset, offset + length));
      offset += length;
      return value;
    } catch {
      return null;
    }
  };
  const flags = readCharacterString();
  const service = readCharacterString();
  const regexp = readCharacterString();
  if (flags === null || service === null || regexp === null) return null;
  const replacement = decodeUncompressedName(wire.subarray(offset));
  if (!replacement) return null;
  return { order: String(view.getUint16(0)), preference: String(view.getUint16(2)), flags, service, regexp, replacement };
}

function decodeCertWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 5) return null;
  const view = new DataView(wire.buffer, wire.byteOffset, wire.byteLength);
  return {
    certificateType: String(view.getUint16(0)),
    keyTag: String(view.getUint16(2)),
    algorithm: String(wire[4]),
    certificate: encodeBase64(wire.subarray(5)),
  };
}

function bytesToHex(bytes: Uint8Array): string {
  return [...bytes].map(byte => byte.toString(16).padStart(2, '0')).join('');
}

function decodeCdsWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 4) return null;
  if (wire.length === 5 && wire.every(byte => byte === 0)) return { keyTag: '0', algorithm: '0', digestType: '0', digest: '0' };
  return { keyTag: String((wire[0] << 8) | wire[1]), algorithm: String(wire[2]), digestType: String(wire[3]), digest: bytesToHex(wire.subarray(4)) };
}

function decodeCdnskeyWire(rdata: string): Record<string, string> | null {
  const wire = decodeGenericRdata(rdata);
  if (!wire || wire.length < 4) return null;
  if (wire.length === 5 && wire[0] === 0 && wire[1] === 0 && wire[2] === 3 && wire[3] === 0 && wire[4] === 0) {
    return { flags: '0', protocol: '3', algorithm: '0', publicKey: '0' };
  }
  return { flags: String((wire[0] << 8) | wire[1]), protocol: String(wire[2]), algorithm: String(wire[3]), publicKey: encodeBase64(wire.subarray(4)) };
}

function encodeBase64(bytes: Uint8Array): string {
  let binary = '';
  for (let offset = 0; offset < bytes.length; offset += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(offset, offset + 0x8000));
  }
  return btoa(binary);
}

function quoteDnsCharacterString(value: string): string {
  return `"${value.replace(/(["\\])/g, '\\$1')}"`;
}

function quoteIsdnCharacterString(value: string): string {
  return `"${Array.from(value).map(character => {
    const code = character.charCodeAt(0);
    if (code < 0x20 || code > 0x7e) return `\\${String(code).padStart(3, '0')}`;
    return character === '"' || character === '\\' ? `\\${character}` : character;
  }).join('')}"`;
}

function normalizeTokenList(value: string | undefined): string {
  return (value ?? '').trim().replace(/\s+/g, ' ');
}

function joinValues(values: Record<string, string>, keys: string[]): string {
  return keys.map(key => values[key] ?? '').join(' ').trim();
}

type RecordEncoder = (values: Record<string, string>) => string;

const encodeMailboxTarget: RecordEncoder = values => values.target ?? '';

const RECORD_ENCODERS: Partial<Record<RecordType, RecordEncoder>> = {
  WKS: values => `${values.address ?? ''} ${values.protocol ?? ''} ${normalizeTokenList(values.services)}`.trim(),
  MD: encodeMailboxTarget,
  MF: encodeMailboxTarget,
  MB: encodeMailboxTarget,
  MG: encodeMailboxTarget,
  MR: encodeMailboxTarget,
  MINFO: values => joinValues(values, ['mailboxName', 'errorMailboxName']),
  ISDN: values => `${quoteIsdnCharacterString(values.address ?? '')}${values.subaddress ? ` ${quoteIsdnCharacterString(values.subaddress)}` : ''}`,
  CSYNC: values => `${values.serial ?? ''} ${values.flags ?? ''} ${normalizeTokenList(values.typesPresent)}`.trim(),
  NSEC3PARAM: values => joinValues(values, ['algorithm', 'flags', 'iterations', 'salt']),
  NSEC3: values => `${joinValues(values, ['algorithm', 'flags', 'iterations', 'salt', 'nextHash'])} ${normalizeTokenList(values.typesPresent)}`.trim(),
  NSEC: values => `${values.nextName ?? ''} ${normalizeTokenList(values.typesPresent)}`.trim(),
  NAPTR: values => `${values.order ?? ''} ${values.preference ?? ''} ${quoteDnsCharacterString(values.flags ?? '')} ${quoteDnsCharacterString(values.service ?? '')} ${quoteDnsCharacterString(values.regexp ?? '')} ${values.replacement ?? ''}`.trim(),
  CERT: values => `${values.certificateType ?? ''} ${values.keyTag ?? ''} ${values.algorithm ?? ''} ${(values.certificate ?? '').replace(/\s+/g, '')}`.trim(),
  CDS: values => joinValues(values, ['keyTag', 'algorithm', 'digestType', 'digest']),
  CDNSKEY: values => joinValues(values, ['flags', 'protocol', 'algorithm', 'publicKey']),
  OPENPGPKEY: values => (values.publicKey ?? '').replace(/\s+/g, ''),
  ZONEMD: values => `${values.serial ?? ''} ${values.scheme ?? ''} ${values.hashAlgorithm ?? ''} ${(values.digest ?? '').replace(/\s+/g, '')}`.trim(),
  URI: values => `${values.priority ?? ''} ${values.weight ?? ''} "${values.uriTarget ?? ''}"`.trim(),
  LOC: values => joinValues(values, [
    'latitudeDegrees', 'latitudeMinutes', 'latitudeSeconds', 'latitudeDirection',
    'longitudeDegrees', 'longitudeMinutes', 'longitudeSeconds', 'longitudeDirection',
    'altitude', 'size', 'horizontalPrecision', 'verticalPrecision',
  ]),
  CAA: values => `${values.flags ?? ''} ${values.tag ?? ''} ${quoteDnsCharacterString(values.value ?? '')}`.trim(),
  HINFO: values => `${quoteDnsCharacterString(values.cpu ?? '')} ${quoteDnsCharacterString(values.os ?? '')}`,
};

export function encodeRecordFields(type: RecordType, values: Record<string, string>): string {
  const encoder = RECORD_ENCODERS[type];
  if (encoder) return encoder(values);
  return RECORD_INPUTS[type].fields.map(item => values[item.key] ?? '').join(' ').trim();
}

function unescapeNaptrString(value: string): string {
  const bytes: number[] = [];
  for (let index = 0; index < value.length;) {
    if (value[index] === '\\' && index + 3 < value.length && /^\d{3}$/.test(value.slice(index + 1, index + 4))) {
      bytes.push(Number(value.slice(index + 1, index + 4)) & 255);
      index += 4;
    } else if (value[index] === '\\' && index + 1 < value.length) {
      bytes.push(...new TextEncoder().encode(value[index + 1]));
      index += 2;
    } else {
      const point = value.codePointAt(index)!;
      const character = String.fromCodePoint(point);
      bytes.push(...new TextEncoder().encode(character));
      index += character.length;
    }
  }
  return new TextDecoder().decode(new Uint8Array(bytes));
}

function unescapeUriTarget(value: string): string {
  return value.replace(/\\(\d{3}|.)/g, (_match, escaped: string) => /^\d{3}$/.test(escaped) ? String.fromCharCode(Number(escaped)) : escaped);
}

const knownTypes = new Set<string>(RECORD_TYPES);

export function isSupportedRecordType(value: string): boolean {
  const normalized = value.toUpperCase();
  if (knownTypes.has(normalized)) return true;
  const match = /^TYPE(\d{1,5})$/.exec(normalized);
  if (!match) return false;
  const typeCode = Number(match[1]);
  // Match the server's RFC 6895 zone-data admission policy and AUTH-003/RR-007
  // (SOA / TYPE6 is managed via zone settings, never as an ordinary record).
  return typeCode !== 6 && typeCode !== 41 && (
    (typeCode >= 1 && typeCode <= 127)
    || (typeCode >= 256 && typeCode <= 61_439)
    || (typeCode >= 65_280 && typeCode <= 65_534)
  );
}
