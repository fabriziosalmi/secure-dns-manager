import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import { LOCALE_KEYS } from './I18nProvider.tsx';

/*
 * UI-005 and MGMT-025: the UI has a message, in both locales, for every
 * error code the server documents (the docs/api.md table that a Rust test
 * keeps equal to the server's ErrorCode enum), and none for a code the
 * server does not define. A JavaScript test, like designTokens.test.mjs, so
 * it can read the docs with node:fs; it runs from ui/.
 */

/** The codes of the docs/api.md error table: one line per code, between its markers. */
function documentedErrorCodes() {
  const docs = readFileSync('../docs/api.md', 'utf8');
  const table = docs.split('<!-- error-codes:start -->')[1]?.split('<!-- error-codes:end -->')[0] ?? '';
  return [...table.matchAll(/^\| `([a-z0-9_]+)` \|/gm)].map(match => match[1]);
}

/** Codes the UI raises itself, never the server: the read-only demo and an unreachable server. */
const CLIENT_ERROR_CODES = ['demo_read_only', 'network_unavailable'];

describe('every server error code has a message in both locales', () => {
  it('covers the documented codes and only them', () => {
    const documented = documentedErrorCodes();
    expect(documented.length).toBeGreaterThan(50);
    const known = new Set([...documented, ...CLIENT_ERROR_CODES]);
    for (const locale of ['en', 'it']) {
      const keys = new Set(LOCALE_KEYS[locale]);
      expect([...known].filter(code => !keys.has(`err_${code}`)), `${locale}: codes without a message`).toEqual([]);
      expect(LOCALE_KEYS[locale].filter(key => key.startsWith('err_') && !known.has(key.slice('err_'.length))), `${locale}: messages for no code`).toEqual([]);
    }
  });
});
