import ts from 'typescript';
import { describe, expect, it } from 'vitest';

/*
 * UI-005: every user-facing string of the pages and components comes from
 * the dictionary. This scan reads their source and fails on text that
 * bypasses it: JSX text, a string or template literal rendered as a JSX
 * child, a user-facing attribute (aria-label, title, placeholder, alt,
 * label), and the message of a toast or a thrown Error. Protocol names,
 * type mnemonics and DNS syntax stay canonical and are listed here.
 */

/** Text that is canonical in every language: the product name, protocol names, DNS syntax. */
const CANONICAL = new Set(['Secure DNS Manager']);
const USER_FACING_ATTRIBUTES = new Set(['aria-label', 'aria-description', 'aria-placeholder', 'aria-roledescription', 'aria-valuetext', 'title', 'placeholder', 'alt', 'label']);
const WORDS = /[A-Za-zÀ-ÿ]{2,}/;
/** A provider hook used outside its provider: a programming error, never shown to an operator. */
const DEVELOPER_INVARIANT = / must be used within /;

/** The non-test .tsx sources of the pages, the components and the app shell, by path. */
const SOURCES: Record<string, string> = import.meta.glob(
  ['../pages/**/*.tsx', '../components/**/*.tsx', '../App.tsx', '../ManagementApp.tsx', '!**/*.test.tsx'],
  { query: '?raw', import: 'default', eager: true },
);

const visible = (text: string) => text.replace(/\s+/g, ' ').trim();
const userFacing = (text: string) => WORDS.test(text) && !CANONICAL.has(visible(text));

/** Every string in `source` that bypasses the dictionary, as "file:line text". */
export function hardcodedStrings(file: string, source: string): string[] {
  const tree = ts.createSourceFile(file, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX);
  const found: string[] = [];
  const report = (node: ts.Node, text: string) => {
    const { line } = tree.getLineAndCharacterOfPosition(node.getStart(tree));
    found.push(`${file}:${line + 1} ${visible(text)}`);
  };
  const literalText = (node: ts.Node | undefined): string | null => {
    if (!node) return null;
    if (ts.isStringLiteral(node) || ts.isNoSubstitutionTemplateLiteral(node)) return node.text;
    if (ts.isTemplateExpression(node)) return [node.head.text, ...node.templateSpans.map(span => span.literal.text)].join(' ');
    return null;
  };
  const visit = (node: ts.Node) => {
    if (ts.isJsxText(node) && userFacing(node.text)) report(node, node.text);
    if (ts.isJsxExpression(node) && node.parent && (ts.isJsxElement(node.parent) || ts.isJsxFragment(node.parent))) {
      const text = literalText(node.expression);
      if (text !== null && userFacing(text)) report(node, text);
    }
    if (ts.isJsxAttribute(node) && USER_FACING_ATTRIBUTES.has(node.name.getText(tree))) {
      const value = node.initializer;
      const text = value && ts.isStringLiteral(value) ? value.text : value && ts.isJsxExpression(value) ? literalText(value.expression) : null;
      if (text !== null && userFacing(text)) report(node, text);
    }
    if (ts.isCallExpression(node) && ts.isPropertyAccessExpression(node.expression) && node.expression.expression.getText(tree) === 'toast') {
      const text = literalText(node.arguments[0]);
      if (text !== null && userFacing(text)) report(node, text);
    }
    if (ts.isNewExpression(node) && /Error$/.test(node.expression.getText(tree))) {
      const text = literalText(node.arguments?.[0]);
      if (text !== null && userFacing(text) && !DEVELOPER_INVARIANT.test(text)) report(node, text);
    }
    ts.forEachChild(node, visit);
  };
  visit(tree);
  return found;
}

describe('pages and components take every user-facing string from the dictionary', () => {
  it('scans the pages, the components and the app shell', () => {
    const files = Object.keys(SOURCES);
    expect(files.length).toBeGreaterThan(25);
    expect(files).toContain('../pages/ZoneDetail.tsx');
    expect(files.flatMap(file => hardcodedStrings(file, SOURCES[file]))).toEqual([]);
  });

  it('finds each kind of string that bypasses the dictionary', () => {
    const found = hardcodedStrings('probe.tsx', [
      'export const A = () => <p>Schema v{version}</p>;',
      "export const B = () => <p>{'Loading'}</p>;",
      'export const C = () => <input placeholder="Search zones" aria-label={`Filter ${x}`} />;',
      "export const D = () => { toast.error('Could not save'); throw new Error(`Bad ${x} value`); };",
      'export const E = () => <p>{t("ok")} {name} · <code>A</code> Secure DNS Manager</p>;',
    ].join('\n'));
    expect(found).toEqual([
      'probe.tsx:1 Schema v',
      'probe.tsx:2 Loading',
      'probe.tsx:3 Search zones',
      'probe.tsx:3 Filter',
      'probe.tsx:4 Could not save',
      'probe.tsx:4 Bad value',
    ]);
  });
});
