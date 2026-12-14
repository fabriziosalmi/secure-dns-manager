import { describe, expect, it } from 'vitest';
import vectors from './txt-presentation-vectors.json';
import { formatCharacterStrings, parseTxtPresentation, plainTextToPresentation, presentationToPlainText, splitTxtValue } from './txtStrings';
import { validateRecordInput } from './recordValidation';

const hex = (octets: Uint8Array) => Array.from(octets, octet => octet.toString(16).padStart(2, '0')).join('');

describe('TXT presentation rules shared with the server (src/protocol/character_string.rs)', () => {
  it('has the shared vector file', () => {
    expect(vectors.length).toBeGreaterThanOrEqual(30);
  });

  it.each(vectors.map(vector => [vector.note, vector] as const))('%s', (_note, vector) => {
    const parsed = parseTxtPresentation(vector.text);
    // Same acceptance, same octets per string, same canonical text as the API.
    expect(parsed.ok ? parsed.strings.map(hex) : null).toEqual(vector.management);
    expect(parsed.ok ? formatCharacterStrings(parsed.strings) : null).toEqual(vector.canonical);
    // The form blocks exactly the input the API rejects.
    const issue = validateRecordInput({ type: 'TXT', name: 'txt.example.test.', zone: 'example.test.', ttl: 300, fields: { text: vector.text } });
    expect(issue === null).toBe(vector.management !== null);
  });
});

describe('splitting a long TXT value', () => {
  it('splits a 300-octet value into 255 + 45 octets and keeps it valid', () => {
    const value = `v=DKIM1; k=rsa; p=${'M'.repeat(282)}`;
    expect(new TextEncoder().encode(value).length).toBe(300);
    const split = splitTxtValue(value);
    const parsed = parseTxtPresentation(split);
    expect(parsed.ok && parsed.strings.map(string => string.length)).toEqual([255, 45]);
    expect(split).toBe(`"${value.slice(0, 255)}" "${value.slice(255)}"`);
  });

  it('re-splits the joined strings of an already quoted value', () => {
    expect(splitTxtValue('"ab" "cd"')).toBe('"abcd"');
    const parsed = parseTxtPresentation(splitTxtValue(`"${'a'.repeat(200)}" "${'b'.repeat(200)}"`));
    expect(parsed.ok && parsed.strings.map(string => string.length)).toEqual([255, 145]);
  });

  it('quotes a short unquoted value as one string', () => {
    expect(splitTxtValue('v=spf1 mx -all')).toBe('"v=spf1 mx -all"');
  });

  it('never cuts inside a UTF-8 sequence', () => {
    const value = `${'a'.repeat(254)}à${'b'.repeat(10)}`;
    const parsed = parseTxtPresentation(splitTxtValue(value));
    expect(parsed.ok && parsed.strings.map(string => string.length)).toEqual([254, 12]);
    expect(parsed.ok && new TextDecoder('utf-8', { fatal: true }).decode(parsed.strings[1])).toBe(`à${'b'.repeat(10)}`);
  });

  it('turns a plain value into its exact octets in quoted, escaped strings of at most 255 octets', () => {
    expect(plainTextToPresentation('v=spf1 mx -all')).toBe('"v=spf1 mx -all"');
    expect(plainTextToPresentation('say "hi" \\o/')).toBe('"say \\"hi\\" \\\\o/"');
    expect(plainTextToPresentation('citt\u00e0')).toBe('"citt\\195\\160"');
    expect(plainTextToPresentation(' padded ')).toBe('" padded "');
    expect(plainTextToPresentation('x'.repeat(300))).toBe(`"${'x'.repeat(255)}" "${'x'.repeat(45)}"`);
    expect(plainTextToPresentation('')).toBe('');
  });

  it('reads a stored value back as plain text only when typing it again gives the same strings', () => {
    expect(presentationToPlainText('"v=spf1 mx -all"')).toBe('v=spf1 mx -all');
    expect(presentationToPlainText(`"${'a'.repeat(255)}" "${'b'.repeat(45)}"`)).toBe(`${'a'.repeat(255)}${'b'.repeat(45)}`);
    expect(presentationToPlainText('"citt\\195\\160"')).toBe('citt\u00e0');
    // Own boundaries, binary octets, RFC 3597 and invalid text stay in DNS format.
    expect(presentationToPlainText('"part one" "part two"')).toBeNull();
    expect(presentationToPlainText('"\\255"')).toBeNull();
    expect(presentationToPlainText('\\# 2 0141')).toBeNull();
    expect(presentationToPlainText('two words')).toBeNull();
    for (const value of ['plain', 'with "quotes" and \\ slash', 'x'.repeat(600), 'gr\u00fc\u00dfe '.repeat(80)]) {
      expect(presentationToPlainText(plainTextToPresentation(value))).toBe(value);
    }
  });
});
