import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';

const css = readFileSync('src/index.css', 'utf8');

function variables(block) {
  return Object.fromEntries([...block.matchAll(/--(ds-[\w-]+):\s*(#[\da-fA-F]{6})\s*;/g)]
    .map(([, name, value]) => [name, value]));
}

function themeBlock(selector) {
  const start = css.indexOf(`${selector} {`);
  expect(start, `missing ${selector} token block`).toBeGreaterThanOrEqual(0);
  const end = css.indexOf('\n  }', start);
  expect(end, `unterminated ${selector} token block`).toBeGreaterThan(start);
  return variables(css.slice(start, end));
}

function luminance(hex) {
  const channels = hex.slice(1).match(/.{2}/g).map(value => parseInt(value, 16) / 255)
    .map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4);
  return 0.2126 * channels[0] + 0.7152 * channels[1] + 0.0722 * channels[2];
}

function contrast(foreground, background) {
  const a = luminance(foreground);
  const b = luminance(background);
  return (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05);
}

describe('semantic theme token contrast', () => {
  for (const selector of [':root', '.dark']) {
    it(`${selector} keeps normal text roles above 4.5:1 on their intended backgrounds`, () => {
      const token = themeBlock(selector);
      const pairs = [
        ['ds-text', 'ds-ground', 'primary text on page'],
        ['ds-text', 'ds-surface', 'primary text on surface'],
        ['ds-text-secondary', 'ds-surface', 'secondary text on surface'],
        ['ds-muted', 'ds-surface', 'muted text on surface'],
        ['ds-subtle', 'ds-surface', 'subtle text on surface'],
        ['ds-accent', 'ds-surface', 'accent text on surface'],
        ['ds-danger', 'ds-surface', 'danger text on surface'],
        ['ds-warning', 'ds-surface', 'warning text on surface'],
        ['ds-success', 'ds-surface', 'success text on surface'],
        ['ds-warning-text', 'ds-warning-bg', 'warning text in warning banner'],
        ['ds-accent-foreground', 'ds-accent-solid', 'text on primary action'],
        ['ds-danger', 'ds-danger-bg', 'danger text in danger banner'],
        ['ds-success', 'ds-success-bg', 'success text in success banner'],
      ];
      for (const [foreground, background, label] of pairs) {
        expect(token[foreground], `${selector}: missing ${foreground}`).toBeDefined();
        expect(token[background], `${selector}: missing ${background}`).toBeDefined();
        expect(contrast(token[foreground], token[background]), `${selector}: ${label}`).toBeGreaterThanOrEqual(4.5);
      }
    });
  }
});
