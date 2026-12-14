// Fails unless the built UI (dist/) carries the third-party notices and
// licenses that its adapted components and bundled fonts require (UI-009).
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';

const root = new URL('..', import.meta.url).pathname;
const dist = join(root, 'dist');
const failures = [];

for (const file of ['THIRD_PARTY_NOTICES.md', 'LICENSE-SECURE-PROXY-MANAGER']) {
  const shipped = join(dist, file);
  if (!existsSync(shipped)) failures.push(`dist/${file} is missing`);
  else if (!readFileSync(shipped).equals(readFileSync(join(root, file)))) failures.push(`dist/${file} differs from ui/${file}`);
}

const fonts = join(dist, 'fonts');
const fontDirs = existsSync(fonts) ? readdirSync(fonts).filter(name => statSync(join(fonts, name)).isDirectory()) : [];
if (fontDirs.length === 0) failures.push('dist/fonts has no font directories');
for (const dir of fontDirs) {
  if (!existsSync(join(fonts, dir, 'OFL.txt'))) failures.push(`dist/fonts/${dir}/OFL.txt is missing`);
}

if (failures.length > 0) {
  console.error(failures.map(failure => `NOTICE CHECK FAILED: ${failure}`).join('\n'));
  process.exit(1);
}
console.log(`notice check passed: 2 license files, ${fontDirs.length} font licenses`);
