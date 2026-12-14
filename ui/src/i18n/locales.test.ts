import { describe, expect, it } from 'vitest';
import { LOCALE_KEYS, MESSAGE_KEYS, messageFor, type Locale } from './I18nProvider';

/*
 * UI-005: English and Italian cover the same user-facing strings. These
 * tests fail when a key is missing from either locale, when a message is
 * empty, or when the two locales disagree on the values a message takes.
 * errorCodes.test.mjs checks that every server error code has a message.
 */

const LOCALES: Locale[] = ['en', 'it'];
const placeholders = (text: string) => [...text.matchAll(/\{(\w+)\}/g)].map(match => match[1]).sort();

describe('English and Italian cover the same messages', () => {
  it('define exactly the same keys', () => {
    const italian = new Set(LOCALE_KEYS.it);
    const english = new Set(LOCALE_KEYS.en);
    expect(LOCALE_KEYS.en.filter(key => !italian.has(key)), 'keys only in English').toEqual([]);
    expect(LOCALE_KEYS.it.filter(key => !english.has(key)), 'keys only in Italian').toEqual([]);
    expect(LOCALE_KEYS.it.length).toBeGreaterThan(400);
  });

  it('leave no message empty', () => {
    for (const locale of LOCALES) {
      expect(MESSAGE_KEYS.filter(key => messageFor(locale, key).trim() === ''), locale).toEqual([]);
    }
  });

  it('take the same values in both locales', () => {
    const differing = MESSAGE_KEYS.filter(key => placeholders(messageFor('en', key)).join() !== placeholders(messageFor('it', key)).join());
    expect(differing).toEqual([]);
  });
});
