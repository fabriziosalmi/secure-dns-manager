import assert from 'node:assert/strict';
import { chromium } from 'playwright';

const baseUrl = process.env.RDNS_UX_URL ?? 'http://127.0.0.1:5173';
const browser = await chromium.launch({ headless: true });
const page = await browser.newPage({ viewport: { width: 390, height: 844 } });
page.setDefaultTimeout(7_000);

/*
 * UX-01 and UX-05: at each phone and tablet width, the page never scrolls
 * sideways, and no control in the main area is clipped: each one lies within
 * the viewport, or within a container the user can scroll sideways to reach
 * it (and that container's visible window is itself not clipped). Visually
 * hidden elements (1 px, sr-only) are not controls anyone sees.
 */
const LAYOUT_WIDTHS = [320, 390, 768];
async function layoutAt(width) {
  await page.setViewportSize({ width, height: 844 });
  await page.waitForTimeout(150);
  return page.evaluate(() => {
    const viewport = document.documentElement.clientWidth;
    const describe = element => `${element.tagName.toLowerCase()} "${(element.getAttribute('aria-label') || element.textContent || element.getAttribute('placeholder') || '').trim().slice(0, 50)}"`;
    const clipped = [];
    for (const control of document.querySelectorAll('main button, main a[href], main input, main select, main textarea')) {
      const rect = control.getBoundingClientRect();
      if (rect.width <= 1 || rect.height <= 1 || getComputedStyle(control).visibility === 'hidden') continue;
      // The part of the control that must be reachable: the control itself, then the visible window of each scroll container around it.
      let subject = { left: rect.left, right: rect.right };
      for (let element = control.parentElement; element && element !== document.documentElement; element = element.parentElement) {
        const style = getComputedStyle(element);
        if (style.overflowX === 'visible') continue;
        const box = element.getBoundingClientRect();
        const scrollable = (style.overflowX === 'auto' || style.overflowX === 'scroll') && element.scrollWidth > element.clientWidth + 1;
        if (scrollable) {
          const start = subject.left - box.left + element.scrollLeft;
          const end = subject.right - box.left + element.scrollLeft;
          if (start < -0.5 || end > element.scrollWidth + 0.5) clipped.push(`${describe(control)} beyond the scroll area of ${element.tagName.toLowerCase()}.${element.className}`);
          subject = { left: box.left, right: box.left + element.clientWidth };
        } else if (subject.left < box.left - 0.5 || subject.right > box.right + 0.5) {
          clipped.push(`${describe(control)} [${Math.round(rect.left)}, ${Math.round(rect.right)}] clipped by ${element.tagName.toLowerCase()} [${Math.round(box.left)}, ${Math.round(box.right)}]`);
          break;
        }
      }
      if (subject.left < -0.5 || subject.right > viewport + 0.5) clipped.push(`${describe(control)} [${Math.round(subject.left)}, ${Math.round(subject.right)}] outside the ${viewport}px viewport`);
    }
    // UX-01's cause: an absolutely positioned element in a table (the sr-only header labels) whose containing block
    // is outside the table's own wrapper is placed against the page and can widen it whenever the table is wider
    // than its wrapper. Every one must be contained by its wrapper.
    for (const wrapper of document.querySelectorAll('.data-table')) {
      for (const element of wrapper.querySelectorAll('*')) {
        if (getComputedStyle(element).position !== 'absolute') continue;
        if (!element.offsetParent || !wrapper.contains(element.offsetParent)) clipped.push(`${describe(element)} in a table is positioned against ${element.offsetParent?.tagName.toLowerCase() ?? 'the page'}, outside its table wrapper`);
      }
    }
    return { viewport, document: document.documentElement.scrollWidth, clipped: [...new Set(clipped)] };
  });
}
async function checkLayout(label) {
  for (const width of LAYOUT_WIDTHS) {
    const layout = await layoutAt(width);
    assert.ok(layout.document <= layout.viewport, `${label}: horizontal page overflow at ${width}px: ${JSON.stringify({ viewport: layout.viewport, document: layout.document })}`);
    assert.deepEqual(layout.clipped, [], `${label}: clipped controls, or hidden labels positioned outside their table, at ${width}px`);
  }
}
/** Below 48rem a stacking table shows rows as cards; from 48rem it is a table again. */
async function tableLayout(selector) {
  return page.locator(selector).evaluate(table => ({
    row: getComputedStyle(table.querySelector('tbody tr')).display,
    hiddenHeaders: [...table.querySelectorAll('thead th')].filter(th => th.getBoundingClientRect().width <= 1).length,
    roles: [table.getAttribute('role'), table.querySelector('tbody tr')?.getAttribute('role'), table.querySelector('tbody th')?.getAttribute('role'), table.querySelector('tbody td')?.getAttribute('role')],
  }));
}

try {
  await page.addInitScript(() => {
    localStorage.setItem('rdns_locale', 'en');
    localStorage.setItem('rdns_theme', 'light');
    localStorage.setItem('theme', 'dark');
    const toggle = DOMTokenList.prototype.toggle;
    DOMTokenList.prototype.toggle = function (token, force) {
      if (this === document.documentElement.classList && token === 'dark') window.__earlyTheme = force ? 'dark' : 'light';
      return toggle.call(this, token, force);
    };
  });
  await page.goto(baseUrl, { waitUntil: 'networkidle' });
  assert.equal(await page.evaluate(() => window.__earlyTheme), 'light', 'pre-paint theme script must honor the current setting over a stale legacy value');
  await page.getByRole('button', { name: 'Explore the demo' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();

  for (const width of [320, 390, 768, 1440]) {
    await page.setViewportSize({ width, height: 844 });
    await page.waitForTimeout(100);
    const dimensions = await page.evaluate(() => ({
      viewport: document.documentElement.clientWidth,
      document: document.documentElement.scrollWidth,
    }));
    assert.ok(dimensions.document <= dimensions.viewport, `horizontal page overflow at ${width}px: ${JSON.stringify(dimensions)}`);
    const unnamedControls = await page.locator('button:visible, a:visible').evaluateAll(elements => elements
      .filter(element => !(element.getAttribute('aria-label') || element.innerText || '').trim())
      .map(element => element.outerHTML.slice(0, 160)));
    assert.deepEqual(unnamedControls, [], `visible controls need accessible names at ${width}px`);
  }

  await page.setViewportSize({ width: 390, height: 844 });
  // The skip link comes first (UX-22), then the menu button.
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Skip to main content');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Open menu');
  await page.keyboard.press('Enter');
  await page.waitForFunction(() => document.activeElement?.getAttribute('href') === '/');
  assert.equal(await page.evaluate(() => document.activeElement?.innerText?.trim()), 'DNS zones');
  // The links in their groups' order: DNS (zones, import, forward zones), Insights (analytics, audit, status), System (settings).
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Import zone');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Forward zones');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Analytics');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Audit log');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Server status');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Settings');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Sign out');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Close menu');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.innerText?.trim()), 'DNS zones');
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Close menu');
  await page.keyboard.press('Escape');
  await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Open menu' && document.activeElement?.getAttribute('aria-expanded') === 'false');
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Open menu');
  assert.equal(await page.getByRole('button', { name: 'Open menu' }).getAttribute('aria-expanded'), 'false');

  await page.getByRole('button', { name: 'Open menu' }).click();
  await page.getByRole('link', { name: 'Settings' }).click();
  await page.getByRole('heading', { name: 'Settings' }).waitFor();
  await page.waitForFunction(() => document.activeElement?.getAttribute('aria-label') === 'Open menu' && document.activeElement?.getAttribute('aria-expanded') === 'false');
  assert.equal(await page.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Open menu');

  // Demo pages with tables, at phone and tablet widths: the zones list, a zone with many records (every page
  // loaded), and the server status page.
  await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  await page.locator('tr[data-zone-name]').first().waitFor();
  await checkLayout('zones list');
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(await tableLayout('table[data-zones-table]'), { row: 'grid', hiddenHeaders: 3, roles: ['table', 'row', 'rowheader', 'cell'] }, 'the zones table must stack at 390px');
  await page.setViewportSize({ width: 768, height: 844 });
  assert.equal((await tableLayout('table[data-zones-table]')).row, 'table-row', 'the zones table must be a table at 768px');

  await page.goto(`${baseUrl}/zones/example.com.`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'example.com.' }).waitFor();
  await page.locator('tr[data-record-id]').first().waitFor();
  while (await page.getByRole('button', { name: 'Load more records' }).count() > 0) {
    const before = await page.locator('tr[data-record-id]').count();
    await page.getByRole('button', { name: 'Load more records' }).click();
    await page.waitForFunction(count => document.querySelectorAll('tr[data-record-id]').length > count, before);
  }
  const demoRecords = await page.locator('tr[data-record-id]').count();
  assert.ok(demoRecords > 100, `the zone detail check needs more than one page of records, found ${demoRecords}`);
  await checkLayout(`zone detail with ${demoRecords} records`);
  await page.setViewportSize({ width: 390, height: 844 });
  assert.deepEqual(await tableLayout('table[data-records-table]'), { row: 'grid', hiddenHeaders: 2, roles: ['table', 'row', 'rowheader', 'cell'] }, 'the record table must stack at 390px');

  await page.goto(`${baseUrl}/status`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'Server status' }).waitFor();
  await checkLayout('status page');
  await page.goto(`${baseUrl}/settings`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'Settings' }).waitFor();
  await page.setViewportSize({ width: 390, height: 844 });

  // Exercise the authenticated interface with a deterministic mocked API. This
  // covers the real login and modal shell without claiming database CRUD proof.
  await page.getByRole('button', { name: 'Open menu' }).click();
  await page.getByRole('button', { name: 'Sign out' }).click();
  let completeCreate;
  const createResponse = new Promise(resolve => { completeCreate = resolve; });
  // An import preview of 150 record changes with long names, for the import page layout check.
  const longLabel = 'a-rather-long-label-that-goes-on-for-a-while';
  const previewRecords = Array.from({ length: 150 }, (_, index) => ({
    name: `${longLabel}-${index}.${index % 2 ? 'sub.' : ''}example.test.`, rtype: index % 3 ? 'A' : 'TXT', rclass: 'IN', ttl: [300, 60, 3600][index % 3],
    rdata: index % 3 ? `192.0.2.${index}` : `"v=DKIM1; k=rsa; p=${'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'.repeat(3)}"`, active: index % 4 !== 0,
  }));
  const importDocument = {
    format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-06T12:00:00.000000Z',
    zone: { name: 'example.test.', active: false, soa: { mname: 'ns1.example.test.', rname: 'hostmaster.example.test.', serial: 1, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 } },
    records: previewRecords,
  };
  const importPreview = {
    mode: 'create', zone: 'example.test.', base_etag: null, source_serial: 1, effective_serial: 1, creates: 150, updates: 0, deletes: 0,
    record_changes: previewRecords.map(record => ({ action: 'create', before: null, after: record })),
    soa_changes: [], conflicts: [], warnings: [], canonicalization_notices: [], plan_hash: 'sha256:ux-audit', preview_id: 'prev_uxaudit0123456789abcdef01234567', preview_expires_at: '2026-12-15T23:59:00.000000Z',
  };
  // Zones and a zone of 150 records with write controls (the demo has none), for the table layout checks.
  const mockZone = (name, id, active) => ({ id, name, soa_mname: `ns1.${longLabel}.example.net.`, soa_rname: `hostmaster.${name}`, soa_serial: 2026110612, soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active, revision: 1, etag: `"zone-${id}-revision-1"` });
  const mockZones = [mockZone('2.0.192.in-addr.arpa.', 1, true), mockZone(`${longLabel}.example.test.`, 2, false), mockZone('bulk.example.test.', 3, true)];
  const mockRecords = Array.from({ length: 150 }, (_, index) => ({ id: index + 1, zone_id: 3, name: `${index % 5 ? 'host' : longLabel}-${index}.bulk.example.test.`, rtype: index % 3 ? 'A' : 'TXT', rclass: 'IN', ttl: 3600, rdata: index % 3 ? `198.51.100.${index}` : `"v=spf1 ${'include:_spf.example.net '.repeat(4)}-all"`, active: index % 4 !== 0 }));
  await page.route('**/api/**', async route => {
    const url = new URL(route.request().url());
    if (route.request().method() === 'GET' && url.pathname === '/api/v1/zones') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: mockZones, next_cursor: null }) });
    }
    if (route.request().method() === 'GET' && url.pathname === '/api/v1/zones/bulk.example.test') {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(mockZones[2]) });
    }
    if (route.request().method() === 'GET' && url.pathname === '/api/v1/zones/bulk.example.test/records') {
      const second = url.searchParams.get('cursor') === 'p2';
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({ items: second ? mockRecords.slice(100) : mockRecords.slice(0, 100), next_cursor: second ? null : 'p2' }) });
    }
    if (route.request().method() === 'POST' && route.request().url().includes('/api/v1/imports/validate')) {
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(importPreview) });
    }
    if (route.request().method() === 'POST' && route.request().url().endsWith('/api/v1/zones')) {
      await createResponse;
      return route.fulfill({ status: 201, contentType: 'application/json', body: '{"id":1,"name":"example.test.","soa_mname":"ns1.example.test.","soa_rname":"hostmaster.example.test.","soa_serial":1,"soa_refresh":3600,"soa_retry":900,"soa_expire":604800,"soa_minimum":300,"soa_ttl":3600,"active":false,"revision":1,"etag":"zone-1-revision-1"}' });
    }
    if (route.request().url().endsWith('/api/v1/capabilities')) {
      const transports = Object.fromEntries(['udp', 'tcp', 'dot', 'doh', 'doq'].map(name => [name, {
        listener: { implementation: 'implemented', state: 'enabled', addresses: ['127.0.0.1:53'] },
        upstream: { implementation: 'implemented', state: 'enabled' },
        limits: {},
      }]));
      return route.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify({
        schema_version: 1, server_version: '1.0.0', api_schema_version: 'v1', mode: 'both', transports,
      }) });
    }
    return route.fulfill({ status: 200, contentType: 'application/json', body: route.request().url().endsWith('/health') ? '{"status":"ok","process":"ok","database":"ok","warnings":[]}' : '[]' });
  });
  await page.setViewportSize({ width: 1440, height: 900 });
  await page.getByLabel('Bearer token').fill('f'.repeat(64));
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'Settings' }).waitFor();
  await page.getByRole('link', { name: 'DNS zones' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  const newZone = page.getByRole('button', { name: 'New zone' });
  await newZone.click();
  const dialog = page.getByRole('dialog', { name: 'Create zone' });
  await dialog.waitFor();
  assert.equal(await dialog.getAttribute('aria-modal'), 'true');
  assert.equal(await page.locator('#root').getAttribute('inert'), '');
  assert.equal(await page.locator('body').evaluate(element => getComputedStyle(element).overflow), 'hidden');
  assert.match(await page.locator('[data-modal-layer]').evaluate(element => getComputedStyle(element).backdropFilter), /blur/);

  const firstField = dialog.getByLabel('Zone name');
  await firstField.focus();
  await page.keyboard.press('Shift+Tab');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'Create zone');
  await page.keyboard.press('Tab');
  assert.equal(await page.evaluate(() => (document.activeElement instanceof HTMLInputElement ? document.activeElement.value : null)), '');
  await page.keyboard.press('Escape');
  await dialog.waitFor({ state: 'detached' });
  assert.equal(await page.locator('#root').getAttribute('inert'), null);
  assert.notEqual(await page.evaluate(() => getComputedStyle(document.body).overflow), 'hidden');
  assert.equal(await page.evaluate(() => document.activeElement?.textContent?.trim()), 'New zone');

  await newZone.click();
  const savingDialog = page.getByRole('dialog', { name: 'Create zone' });
  await savingDialog.getByLabel('Zone name').fill('example.test');
  await savingDialog.getByLabel('MNAME').fill('ns1.example.test.');
  await savingDialog.getByLabel('RNAME').fill('hostmaster.example.test.');
  await savingDialog.getByRole('button', { name: 'Create zone' }).click();
  await savingDialog.getByRole('button', { name: 'Creating…' }).waitFor();
  assert.equal(await savingDialog.getByRole('button', { name: 'Cancel' }).isDisabled(), true);
  await page.keyboard.press('Escape');
  await savingDialog.waitFor({ state: 'visible' });
  completeCreate();
  await savingDialog.waitFor({ state: 'detached' });

  // The zones list and a zone of 150 records with their write controls (Delete, Edit), at every width.
  await page.goto(`${baseUrl}/`, { waitUntil: 'networkidle' });
  await page.locator('tr[data-zone-name]').first().waitFor();
  assert.ok(await page.getByRole('button', { name: 'Delete 2.0.192.in-addr.arpa.' }).count() === 1, 'the zones list must show its Delete buttons');
  await checkLayout('zones list with write controls');
  await page.goto(`${baseUrl}/zones/bulk.example.test.`, { waitUntil: 'networkidle' });
  await page.locator('tr[data-record-id]').first().waitFor();
  await page.getByRole('button', { name: 'Load more records' }).click();
  await page.waitForFunction(() => document.querySelectorAll('tr[data-record-id]').length === 150);
  assert.ok(await page.locator('button[aria-label^="Edit "]').count() === 150, 'the record table must show its Edit buttons');
  await checkLayout('zone detail with 150 records and write controls');

  // The import page with a preview of more than 100 changes: bounded to 100 rows, then laid out at every width.
  await page.goto(`${baseUrl}/import`, { waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'Import zone' }).waitFor();
  await page.locator('input[type="file"]').setInputFiles({ name: 'example.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(importDocument)) });
  await page.getByRole('button', { name: 'Validate and preview' }).click();
  await page.locator('tr[data-preview-position]').first().waitFor();
  assert.equal(await page.locator('tr[data-preview-position]').count(), 100, 'the import preview shows 100 rows at a time');
  await checkLayout('import preview');
  await page.getByRole('button', { name: 'Load more changes' }).click();
  await page.waitForFunction(() => document.querySelectorAll('tr[data-preview-position]').length === 150);
  await checkLayout('import preview, every row');

  console.log('PASS UX-01 UX-05 no horizontal page overflow, no clipped control and no table label positioned outside its table wrapper at 320, 390, 768 px on the zones list and a zone with more than 100 records (demo, read-only), the same two with their Delete and Edit controls (mocked API, 150 records), the status page, and the import page with a 150-change preview; both tables stack into cards with their table roles below 768 px');
  console.log('PASS responsive overflow, keyboard menu, mocked authenticated sign-in, modal focus/inertness/blur, busy-state dismissal guard, and focus restoration');
} finally {
  await browser.close();
}
