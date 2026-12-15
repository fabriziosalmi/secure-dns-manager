import { readdirSync, readFileSync } from 'node:fs';
import { dirname, join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';

const SRC_ROOT = join(dirname(fileURLToPath(import.meta.url)), '..');

function walk(dir) {
  const files = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      if (entry.name === 'test') continue;
      files.push(...walk(full));
    } else if (/\.(ts|tsx|css)$/.test(entry.name) && !/\.test\./.test(entry.name)) {
      files.push(full);
    }
  }
  return files;
}

describe('UI-004 semantic design tokens enforcement', () => {
  it('defines light and dark semantic tokens and forbids raw color utilities in UI components', () => {
    const rawColorClassRe =
      /\b(?:bg|text|border|ring|fill|stroke)-(?:black|white|gray|slate|zinc|neutral|stone)(?:\/\d+|-\d+)?\b/g;
    const rawHexOrRgbInTsxRe = /#[0-9a-fA-F]{3,8}\b|\brgba?\(|\bhsla?\(/g;

    const violations = [];
    for (const file of walk(SRC_ROOT)) {
      const rel = relative(SRC_ROOT, file);
      if (rel === 'index.css') continue;
      const content = readFileSync(file, 'utf8');
      for (const match of content.matchAll(rawColorClassRe)) {
        violations.push(`${rel}: raw Tailwind color class "${match[0]}"`);
      }
      if (file.endsWith('.tsx')) {
        for (const match of content.matchAll(rawHexOrRgbInTsxRe)) {
          violations.push(`${rel}: raw color literal "${match[0]}"`);
        }
      }
    }
    expect(violations, 'UI components must use semantic design tokens only').toEqual([]);
  });

  it('keeps ui/src/index.css free of raw hex literals outside token definition blocks', () => {
    const css = readFileSync(join(SRC_ROOT, 'index.css'), 'utf8');
    for (const token of [
      '--color-ground:',
      '--color-surface:',
      '--color-ink:',
      '--color-ink-subtle:',
      '--color-line:',
      '--color-accent:',
      '--color-danger:',
      '--color-warning:',
      '--color-success:',
      '--color-backdrop:',
      '--font-sans:',
      '--font-mono:',
      '--radius-control:',
      '--radius-panel:',
      '--spacing-control:',
    ]) {
      expect(css, `missing semantic token ${token}`).toContain(token);
    }
    expect(css).toContain(':root');
    expect(css).toContain('.dark');

    const badLines = css
      .split('\n')
      .map((line, index) => ({ line, num: index + 1 }))
      .filter(({ line }) => {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('/*') || trimmed.startsWith('*') || trimmed.startsWith('//')) {
          return false;
        }
        if (trimmed.startsWith('--')) return false;
        return /#[0-9a-fA-F]{3,8}\b/.test(trimmed);
      });
    expect(badLines, 'CSS rules outside token definitions must reference semantic var(--*) tokens').toEqual([]);
  });
});
