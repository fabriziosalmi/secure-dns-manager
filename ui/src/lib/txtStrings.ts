// RFC 1035 character-string presentation rules for TXT, mirroring
// src/protocol/character_string.rs. Both sides are checked against the same
// vectors (txt-presentation-vectors.json), so the form rejects exactly what the
// API rejects and shows the octets the server will serve.

export const MAX_CHARACTER_STRING_OCTETS = 255;

export type TxtIssue = 'txtEmpty' | 'txtNeedsQuotes' | 'txtStringTooLong' | 'txtSyntax';

export type TxtParse =
  | { ok: true; strings: Uint8Array[] }
  | { ok: false; issue: TxtIssue };

// Rust `str::trim` removes Unicode White_Space; String.prototype.trim also
// removes U+FEFF, so the set is spelled out.
const RUST_WHITESPACE = '\\t\\n\\v\\f\\r \\u0085\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000';
const LEADING = new RegExp(`^[${RUST_WHITESPACE}]+`, 'u');
const TRAILING = new RegExp(`[${RUST_WHITESPACE}]+$`, 'u');
const rustTrim = (value: string) => value.replace(LEADING, '').replace(TRAILING, '');
// Rust `char::is_ascii_whitespace`: space, tab, LF, FF, CR (not VT).
const asciiWhitespace = (character: string | undefined) => character !== undefined && /^[ \t\n\f\r]$/.test(character);

interface PresentationString { octets: number[]; quoted: boolean }

function utf8(character: string): number[] {
  return [...new TextEncoder().encode(character)];
}

/** Split presentation text into character-strings, decoding escapes. */
export function parsePresentationStrings(text: string): { strings: PresentationString[] } | { issue: TxtIssue } {
  const characters = Array.from(rustTrim(text));
  const strings: PresentationString[] = [];
  let index = 0;
  while (index < characters.length) {
    if (asciiWhitespace(characters[index])) { index += 1; continue; }
    const quoted = characters[index] === '"';
    if (quoted) index += 1;
    const octets: number[] = [];
    let closed = !quoted;
    while (index < characters.length) {
      const character = characters[index++];
      if (character === '\\') {
        const escaped = characters[index++];
        if (escaped === undefined) return { issue: 'txtSyntax' };
        if (/^[0-9]$/.test(escaped)) {
          const digits = [escaped, characters[index], characters[index + 1]];
          if (!digits.every(digit => digit !== undefined && /^[0-9]$/.test(digit))) return { issue: 'txtSyntax' };
          index += 2;
          const value = Number(digits.join(''));
          if (value > 255) return { issue: 'txtSyntax' };
          octets.push(value);
        } else {
          octets.push(...utf8(escaped));
        }
      } else if (character === '"' && quoted) {
        closed = true;
        if (index < characters.length && !asciiWhitespace(characters[index])) return { issue: 'txtSyntax' };
        break;
      } else if (character === '"') {
        return { issue: 'txtSyntax' };
      } else if (!quoted && asciiWhitespace(character)) {
        break;
      } else {
        octets.push(...utf8(character));
      }
    }
    if (!closed) return { issue: 'txtSyntax' };
    if (octets.length > MAX_CHARACTER_STRING_OCTETS) return { issue: 'txtStringTooLong' };
    strings.push({ octets, quoted });
  }
  return { strings };
}

/** The management API contract (`parse_management_strings`). */
export function parseTxtPresentation(text: string): TxtParse {
  const parsed = parsePresentationStrings(text);
  if ('issue' in parsed) return { ok: false, issue: parsed.issue };
  if (parsed.strings.length === 0) return { ok: false, issue: 'txtEmpty' };
  const singlePlainWord = parsed.strings.length === 1 && !text.includes('\\');
  if (!singlePlainWord && parsed.strings.some(string => !string.quoted)) return { ok: false, issue: 'txtNeedsQuotes' };
  return { ok: true, strings: parsed.strings.map(string => Uint8Array.from(string.octets)) };
}

/** Canonical form (`format_character_strings`). */
export function formatCharacterStrings(strings: readonly Uint8Array[]): string {
  return strings.map(string => `"${Array.from(string, octet => {
    if (octet === 0x22) return '\\"';
    if (octet === 0x5c) return '\\\\';
    if (octet >= 0x20 && octet <= 0x7e) return String.fromCharCode(octet);
    return `\\${String(octet).padStart(3, '0')}`;
  }).join('')}"`).join(' ');
}

/** Octets in strings of at most 255, never cut inside a UTF-8 sequence. */
function splitOctets(octets: readonly number[]): Uint8Array[] {
  const chunks: Uint8Array[] = [];
  let start = 0;
  while (start < octets.length) {
    let end = Math.min(start + MAX_CHARACTER_STRING_OCTETS, octets.length);
    if (end < octets.length) {
      let boundary = end;
      while (boundary > start && (octets[boundary] & 0xc0) === 0x80) boundary -= 1;
      if (boundary > start) end = boundary;
    }
    chunks.push(Uint8Array.from(octets.slice(start, end)));
    start = end;
  }
  return chunks;
}

/**
 * Join the value into one logical text and split it into strings of at most
 * 255 octets, never inside a UTF-8 sequence. Text the API would reject (for
 * example unquoted words) is taken literally, as one logical value.
 */
export function splitTxtValue(text: string): string {
  const parsed = parseTxtPresentation(text);
  const octets = parsed.ok
    ? parsed.strings.flatMap(string => Array.from(string))
    : Array.from(new TextEncoder().encode(rustTrim(text)));
  const chunks = splitOctets(octets);
  return formatCharacterStrings(chunks.length ? chunks : [new Uint8Array()]);
}

/**
 * The TXT presentation the server stores for a plain value typed as text:
 * its UTF-8 octets exactly as typed, in strings of at most 255 octets, quoted
 * and escaped in the canonical form. An empty value has no strings, so the
 * form reports it instead of storing an empty string by accident.
 */
export function plainTextToPresentation(text: string): string {
  const chunks = splitOctets(Array.from(new TextEncoder().encode(text)));
  return chunks.length ? formatCharacterStrings(chunks) : '';
}

/**
 * The plain value behind a stored presentation, when typing that value as
 * text gives back exactly the same strings: every string valid UTF-8 and the
 * boundaries the ones the automatic split would choose. Anything else (several
 * values with their own boundaries, binary octets) returns null, so the form
 * keeps the DNS presentation and never moves a boundary on its own.
 */
export function presentationToPlainText(presentation: string): string | null {
  const parsed = parseTxtPresentation(presentation);
  if (!parsed.ok) return null;
  const octets = parsed.strings.flatMap(string => Array.from(string));
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(Uint8Array.from(octets));
  } catch {
    return null;
  }
  return plainTextToPresentation(text) === formatCharacterStrings(parsed.strings) ? text : null;
}
