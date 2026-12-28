/*
 * UI-006: the WCAG 2.2 AA accessibility audit of the built UI, run by
 * tests/ux/run.sh against `vite preview` of ui/dist (the bundle that ships).
 *
 * 1. axe-core (rules tagged wcag2a, wcag2aa, wcag21a, wcag21aa, wcag22aa) on
 *    every page and important state, in light and dark theme, English and
 *    Italian, at 1440 and 390 CSS px. Zero violations is the bar. No rule is
 *    disabled and no element is excluded.
 * 2. What axe cannot check, scripted: the skip link (2.4.1), a visible focus
 *    indicator on every tab stop (2.4.7) that is not hidden by anything else
 *    on the page (2.4.11), no keyboard trap outside the modals and Escape out
 *    of every modal (2.1.2), keyboard-only completion of the main flows
 *    (2.1.1), reduced motion honoured (2.3.3 as the UI promises it), pointer
 *    target size of at least 24 x 24 CSS px with the WCAG exceptions (2.5.8),
 *    and the status messages in live regions (4.1.3).
 * 3. The shell conveniences taken from rustcd, scripted: the command palette
 *    (shortcut, combobox keys, server-side zone search, focus back on
 *    Escape), the collapsed sidebar rail (names, tooltips, remembered, never
 *    on a phone), the loading skeletons (replaced by rows or by the error)
 *    and the copy buttons (exact value on the clipboard, announced).
 *
 * The API is mocked in the browser (a small in-memory server below), so no
 * rDNS process is needed. Each check prints one static PASS line; every
 * failure is printed as a FAIL line and the script exits 1.
 */
import assert from 'node:assert/strict';
import { mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { chromium } from 'playwright';
import { AxeBuilder } from '@axe-core/playwright';

const baseUrl = (process.env.RDNS_UX_URL ?? 'http://127.0.0.1:4173').replace(/\/$/, '');
const AXE_TAGS = ['wcag2a', 'wcag2aa', 'wcag21a', 'wcag21aa', 'wcag22aa'];
const THEMES = ['light', 'dark'];
const LOCALES = ['en', 'it'];
const VIEWPORTS = { desktop: { width: 1440, height: 900 }, phone: { width: 390, height: 844 } };
const TOKEN = 'f'.repeat(64);
/** A transition or animation at or under this many milliseconds is not motion (the reduced-motion override sets 0.01 ms). */
const MOTION_THRESHOLD_MS = 10;
const MIN_TARGET = 24;
/** Browser contexts audited at the same time by the axe pass. */
const PARALLEL = Number(process.env.RDNS_A11Y_PARALLEL ?? 4);
/** For local iteration only: a comma-separated subset of the checks below; every check runs by default. */
const ONLY = process.env.RDNS_A11Y_CHECKS ? new Set(process.env.RDNS_A11Y_CHECKS.split(',')) : null;

const failures = [];
function fail(check, message) {
  failures.push(`${check}: ${message}`);
  console.log(`FAIL ${check}: ${message}`);
}

/* ------------------------------------------------------------------ i18n */

/** The UI's own messages (src/i18n), so the audit drives the Italian interface by the same names. */
async function loadMessages() {
  const root = fileURLToPath(new URL('..', import.meta.url));
  const out = await build({ entryPoints: [`${root}src/i18n/I18nProvider.tsx`], bundle: true, write: false, format: 'esm', platform: 'node', packages: 'external', jsx: 'automatic', logLevel: 'silent' });
  const dir = `${root}node_modules/.cache/rdns-a11y-audit`;
  mkdirSync(dir, { recursive: true });
  const file = `${dir}/i18n.mjs`;
  writeFileSync(file, out.outputFiles[0].text);
  const module = await import(pathToFileURL(file).href);
  return locale => (key, values = {}) => {
    let message = module.messageFor(locale, key);
    assert.equal(typeof message, 'string', `missing message ${key}`);
    for (const [name, value] of Object.entries(values)) message = message.replaceAll(`{${name}}`, String(value));
    return message;
  };
}
const translator = await loadMessages();

/* -------------------------------------------------------------- mock API */

const LONG = 'a-rather-long-label-that-goes-on-for-a-while';
function zoneRecord(id, name, active, extra = {}) {
  return { id, name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}`, soa_serial: 2026110601, soa_refresh: 3600, soa_retry: 900, soa_expire: 604800, soa_minimum: 300, soa_ttl: 3600, active, revision: 1, etag: `"zone-${id}-revision-1"`, ...extra };
}

/** An in-memory management API with the shapes of docs/api.md: enough for every page, dialog and write the audit drives. */
class MockApi {
  constructor() { this.reset(); }

  reset({ health = 'ok', zones = 'default' } = {}) {
    /** The roles of the caller (GET /auth/session); an administrator unless a state says otherwise. */
    this.caller = { role: 'admin', zones: [] };
    /** The name of the identity provider on the sign-in page, or null without one. */
    this.provider = null;
    // A request still held by `hold` is let go (aborted): its page has moved on.
    for (const release of this.releases ?? []) release(null);
    this.releases = [];
    this.holds = [];
    /** The q and limit of every GET /zones that carried q (the command palette's searches). */
    this.zoneSearches = [];
    this.health = health;
    this.forced = [];
    this.unexpected = [];
    this.nextId = 1000;
    this.zones = new Map();
    this.records = new Map();
    if (zones === 'empty') return;
    const add = (zone, records) => { this.zones.set(zone.name, zone); this.records.set(zone.name, records); };
    add(zoneRecord(1, 'small.example.test.', true), [
      ['small.example.test.', 'NS', 'ns1.example.net.'],
      ['www.small.example.test.', 'A', '192.0.2.10'],
      ['small.example.test.', 'MX', '10 mail.small.example.test.'],
      ['small.example.test.', 'TXT', '"v=spf1 mx -all"'],
      ['_dmarc.small.example.test.', 'TXT', '"v=DMARC1; p=none" "; rua=mailto:dmarc@example.test"'],
      ['www.small.example.test.', 'AAAA', '2001:db8::10', false],
      ['docs.small.example.test.', 'CNAME', 'www.small.example.test.'],
      ['_sip._tcp.small.example.test.', 'SRV', '10 5 5060 sip.small.example.test.'],
    ].map(([name, rtype, rdata, active = true], index) => ({ id: 100 + index, zone_id: 1, name, rtype, rclass: 'IN', ttl: 3600, rdata, active })));
    add(zoneRecord(2, 'draft.example.test.', false, { soa_serial: 1 }), [
      { id: 200, zone_id: 2, name: 'www.draft.example.test.', rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.20', active: true },
    ]);
    add(zoneRecord(3, 'bulk.example.test.', true), Array.from({ length: 150 }, (_, index) => ({
      id: 300 + index, zone_id: 3, name: `${index % 5 ? 'host' : LONG}-${index}.bulk.example.test.`, rtype: index % 3 ? 'A' : 'TXT', rclass: 'IN', ttl: 3600,
      rdata: index % 3 ? `198.51.100.${index}` : `"v=spf1 ${'include:_spf.example.net '.repeat(4)}-all"`, active: index % 4 !== 0,
    })));
    add(zoneRecord(4, 'restart.example.test.', true, { staleOnce: true }), Array.from({ length: 120 }, (_, index) => ({
      id: 600 + index, zone_id: 4, name: `host-${String(index).padStart(3, '0')}.restart.example.test.`, rtype: 'A', rclass: 'IN', ttl: 3600, rdata: `203.0.113.${index % 250}`, active: true,
    })));
    add(zoneRecord(5, `${LONG}.example.test.`, false), []);
    add(zoneRecord(6, '2.0.192.in-addr.arpa.', true), []);
  }

  /** The next request matching method and path gets this answer instead, once. */
  forceOnce(method, path, status, body) { this.forced.push({ method, path, status, body }); }

  /**
   * The next request matching method and path waits, unanswered, until the
   * returned function is called with { status, body }, or until reset (then
   * it is aborted): a table stays in its first load for as long as needed.
   */
  hold(method, path) {
    let answer;
    const gate = new Promise(resolve => { answer = resolve; });
    this.holds.push({ method, path, gate });
    this.releases.push(answer);
    return reply => answer(reply);
  }

  async handle(route) {
    const request = route.request();
    const url = new URL(request.url());
    const method = request.method();
    const path = url.pathname.replace(/^\/api\/v1/, '');
    const reply = (status, body, headers = {}) => route.fulfill({ status, headers: { 'Content-Type': 'application/json', ...headers }, body: body === undefined ? '' : JSON.stringify(body) });
    const held = this.holds.findIndex(entry => entry.method === method && entry.path.test(path));
    if (held >= 0) {
      const [entry] = this.holds.splice(held, 1);
      const answer = await entry.gate;
      try {
        if (answer) await reply(answer.status, answer.body); else await route.abort();
      } catch { /* the page that asked is gone */ }
      return undefined;
    }
    if (method === 'GET' && path === '/zones' && url.searchParams.has('q')) this.zoneSearches.push({ q: url.searchParams.get('q'), limit: url.searchParams.get('limit') });
    const index = this.forced.findIndex(entry => entry.method === method && entry.path.test(path));
    if (index >= 0) {
      const [entry] = this.forced.splice(index, 1);
      return reply(entry.status, entry.body);
    }
    if (method === 'GET' && path === '/health') {
      if (this.health === 'database-down') return reply(503, { status: 'degraded', process: 'ok', database: 'unavailable', warnings: [] });
      const warnings = this.health === 'warnings' ? ['Recursion is open to every client (recursion.allow_any = true).', 'The DNS cache is limited to 1000 entries, below the recommended minimum.'] : [];
      return reply(200, { status: 'ok', process: 'ok', database: 'ok', warnings });
    }
    if (method === 'GET' && path === '/capabilities') {
      const transports = Object.fromEntries(['udp', 'tcp', 'dot', 'doh', 'doq'].map((name, position) => [name, {
        listener: { implementation: position < 3 ? 'implemented' : 'partially_supported', state: position < 4 ? 'enabled' : 'disabled', addresses: position < 4 ? [`127.0.0.1:${5300 + position}`] : [] },
        upstream: { implementation: 'implemented', state: 'enabled' },
        limits: position === 0 ? { udp_max_inflight: 1024, query_timeout_ms: 2000 } : { listener_connections: 256, idle_timeout_seconds: 30 },
      }]));
      return reply(200, { schema_version: 1, server_version: '1.0.0', api_schema_version: 'v1', mode: 'both', transports });
    }
    if (method === 'GET' && path === '/auth/methods') return reply(200, { oidc: this.provider && { display_name: this.provider } });
    if (method === 'GET' && path === '/auth/session') return reply(200, { principal: 'oidc:ada.example', kind: 'oidc', ...this.caller, session_id: 1, expires_at_unix: 1_800_003_600 });
    if (method === 'GET' && path === '/auth/sessions') {
      const session = (id, principal, role, zones, current) => ({ id, principal, subject: `user-${id}`, role, zones, created_at_unix: 1_800_000_000, expires_at_unix: 1_800_028_800, current });
      return reply(200, { items: [session(1, 'oidc:ada.example', 'admin', [], true), session(2, 'oidc:grace.example', null, [{ zone: 'small.example.test.', role: 'admin' }, { zone: `${LONG}.example.test.`, role: 'readonly' }], false)], truncated: false });
    }
    if (path === '/forward-zones' && method === 'GET') {
      const etag = '"forward-zones-revision-3"';
      const server = (address, server_name = null, path = null) => ({ address, server_name, path, custom_ca: false });
      return reply(200, {
        revision: 3, applied_revision: 2, etag, resolver_enabled: true,
        items: [
          { name: 'corp.example.', transport: 'plain', forwarders: [server('192.0.2.10:53'), server('[2001:db8::10]:53')], dnssec: false, source: 'database', overrides_config_file: true, updated_at: '2026-01-01T00:00:00.000000Z' },
          { name: 'partner.example.', transport: 'doh', forwarders: [server('198.51.100.53:443', 'dns.partner.example', '/dns-query')], dnssec: true, source: 'config_file', overrides_config_file: false, updated_at: null },
        ],
      }, { ETag: etag });
    }
    if (path === '/settings' && (method === 'GET' || method === 'PATCH')) {
      const settingsDoc = {
        schema_version: 1,
        revision: method === 'PATCH' ? 2 : 1,
        etag: method === 'PATCH' ? '"settings-revision-2"' : '"settings-revision-1"',
        precedence: ['env', 'database', 'config_file', 'default'],
        items: [
          {
            key: 'cache.max_ttl',
            category: 'cache',
            value_type: 'integer',
            units: 'seconds',
            min: 60,
            max: 604800,
            default_value: 86400,
            effective_value: 86400,
            effective_source: 'default',
            mutability: 'runtime',
            reload_behavior: 'immediate',
            is_secret: false,
            configured: true,
            updated_at: null,
            description: 'Upper TTL ceiling applied to cached positive DNS answers.',
          },
          {
            key: 'notifications.webhook_secret',
            category: 'secrets',
            value_type: 'secret',
            units: null,
            min: null,
            max: null,
            default_value: null,
            effective_value: null,
            effective_source: 'default',
            mutability: 'runtime',
            reload_behavior: 'immediate',
            is_secret: true,
            configured: false,
            updated_at: null,
            description: 'HMAC signing secret for outbound operator webhook notifications.',
          },
        ],
      };
      return reply(200, settingsDoc, { ETag: settingsDoc.etag });
    }
    if (method === 'GET' && (path === '/runtime/stats' || path === '/stats')) {
      return reply(200, { schema_version: 1, sampled_at_unix_ms: Date.UTC(2026, 10, 6, 12), cache: { entries: 812, max_entries: 10000, estimated_bytes: 1_843_200, max_estimated_bytes: 67_108_864, hits: 120_442, misses: 8_311, insertions: 8_300, rejected_admissions: 11, evictions: 0 }, udp: { inflight_rejections: 0, resolution_timeouts: 3, inflight_limit: 1024 } });
    }
    if (method === 'POST' && path === '/imports/validate') return reply(200, importPreview());
    if (method === 'GET' && path === '/jobs') {
      return reply(200, {
        items: [
          {
            id: 'job_0123456789abcdef0123456789abcdef',
            kind: 'zone_import',
            state: 'succeeded',
            actor: 'admin',
            target_zone: 'small.example.test.',
            progress_percent: 100,
            progress_message: 'zone import committed',
            result: { changed: true, creates: 1, updates: 0, deletes: 0 },
            error_code: null,
            error_message: null,
            retention_days: 7,
            created_at: '2026-11-06T12:00:00.000000Z',
            started_at: '2026-11-06T12:00:01.000000Z',
            completed_at: '2026-11-06T12:00:02.000000Z',
            updated_at: '2026-11-06T12:00:02.000000Z',
          },
        ],
        retention_days: 7,
      });
    }
    const jobMatch = path.match(/^\/jobs\/(job_[0-9a-f]{32})$/);
    if (jobMatch) {
      const job = {
        id: jobMatch[1],
        kind: 'zone_import',
        state: method === 'DELETE' ? 'cancelled' : 'succeeded',
        actor: 'admin',
        target_zone: 'small.example.test.',
        progress_percent: method === 'DELETE' ? 0 : 100,
        progress_message: method === 'DELETE' ? 'cancelled before execution' : 'zone import committed',
        result: null,
        error_code: null,
        error_message: null,
        retention_days: 7,
        created_at: '2026-11-06T12:00:00.000000Z',
        started_at: '2026-11-06T12:00:01.000000Z',
        completed_at: '2026-11-06T12:00:02.000000Z',
        updated_at: '2026-11-06T12:00:02.000000Z',
      };
      return reply(200, job);
    }
    if (path === '/zones') {
      if (method === 'GET') {
        const q = (url.searchParams.get('q') ?? '').toLowerCase();
        const active = url.searchParams.get('active');
        const zones = [...this.zones.values()].filter(zone => zone.name.toLowerCase().includes(q) && (active === null || String(zone.active) === active)).sort((a, b) => a.name < b.name ? -1 : 1);
        return reply(200, this.page(zones, url));
      }
      if (method === 'POST') {
        const body = request.postDataJSON();
        const name = body.name.endsWith('.') ? body.name : `${body.name}.`;
        const zone = zoneRecord(this.nextId++, name, false, { ...body, name, soa_serial: 1, active: false });
        this.zones.set(name, zone);
        this.records.set(name, []);
        return reply(201, zone, { ETag: zone.etag });
      }
    }
    const match = path.match(/^\/zones\/([^/]+)(?:\/(records)(?:\/(\d+))?)?$/);
    const zone = match && this.zones.get(`${decodeURIComponent(match[1])}.`);
    if (match && !zone) return reply(404, { error: 'Zone not found' });
    if (match && !match[2]) {
      if (method === 'GET') return reply(200, zone, { ETag: zone.etag });
      if (method === 'PATCH') { Object.assign(zone, request.postDataJSON()); this.bump(zone); return reply(200, zone, { ETag: zone.etag }); }
      if (method === 'DELETE') { this.zones.delete(zone.name); return reply(204); }
    }
    if (match && match[2] && !match[3]) {
      const records = this.records.get(zone.name);
      if (method === 'GET') {
        if (url.searchParams.get('cursor') && zone.staleOnce) { zone.staleOnce = false; return reply(412, { error: 'The zone changed since this listing started' }); }
        const q = (url.searchParams.get('q') ?? '').toLowerCase();
        const type = url.searchParams.get('type');
        const active = url.searchParams.get('active');
        return reply(200, this.page(records.filter(record => record.name.toLowerCase().includes(q) && (!type || record.rtype === type) && (active === null || String(record.active) === active)), url), { ETag: zone.etag });
      }
      if (method === 'POST') {
        const record = { id: this.nextId++, zone_id: zone.id, ...request.postDataJSON() };
        records.push(record);
        this.bump(zone);
        return reply(201, record, { ETag: zone.etag });
      }
    }
    if (match && match[3]) {
      const records = this.records.get(zone.name);
      const position = records.findIndex(record => record.id === Number(match[3]));
      if (position < 0) return reply(404, { error: 'Record not found' });
      if (method === 'GET') return reply(200, records[position], { ETag: zone.etag });
      if (method === 'PUT') { records[position] = { ...records[position], ...request.postDataJSON() }; this.bump(zone); return reply(200, records[position], { ETag: zone.etag }); }
      if (method === 'DELETE') { records.splice(position, 1); this.bump(zone); return reply(204); }
    }
    this.unexpected.push(`${method} ${url.pathname}${url.search}`);
    return reply(404, { error: 'Not found' });
  }

  bump(zone) {
    zone.revision += 1;
    zone.soa_serial += 1;
    zone.etag = `"zone-${zone.id}-revision-${zone.revision}"`;
  }

  page(items, url) {
    const limit = Number(url.searchParams.get('limit') ?? 100);
    const offset = Number(url.searchParams.get('cursor') ?? 0) || 0;
    return { items: items.slice(offset, offset + limit), next_cursor: offset + limit < items.length ? String(offset + limit) : null };
  }
}

const importRecords = Array.from({ length: 120 }, (_, index) => ({
  name: `${index % 7 ? 'host' : LONG}-${index}.imported.example.test.`, rtype: index % 3 ? 'A' : 'TXT', rclass: 'IN', ttl: [300, 60, 3600][index % 3],
  rdata: index % 3 ? `192.0.2.${index}` : `"v=DKIM1; k=rsa; p=${'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA'.repeat(2)}"`, active: index % 4 !== 0,
}));
const importDocument = {
  format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-06T12:00:00.000000Z',
  zone: { name: 'imported.example.test.', active: false, soa: { mname: 'ns1.imported.example.test.', rname: 'hostmaster.imported.example.test.', serial: 7, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 } },
  records: importRecords,
};
function importPreview() {
  const changes = importRecords.map((record, index) => index < 110
    ? { action: 'create', before: null, after: record }
    : index < 117 ? { action: 'update', before: { ...record, ttl: 86400 }, after: record } : { action: 'delete', before: record, after: null });
  return {
    mode: 'create', zone: 'imported.example.test.', base_etag: null, source_serial: 7, effective_serial: 8, creates: 110, updates: 7, deletes: 3,
    record_changes: changes, soa_changes: [{ field: 'soa_refresh', current: 7200, imported: 3600, effective: 3600 }],
    conflicts: ['The record host-0.imported.example.test. A appears twice in the document.'], warnings: ['The document serial is lower than the current one; the serial advances to 8.'], canonicalization_notices: [], plan_hash: 'sha256:a11y-audit', preview_id: null, preview_expires_at: null,
  };
}

/* --------------------------------------------------------------- helpers */

async function settle(page) {
  await page.evaluate(async () => {
    await document.fonts.ready;
    await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
    // Colours change with a transition (0.01 ms under reduced motion): measure the end state, not a frame of it.
    const running = document.getAnimations().filter(animation => animation.playState !== 'finished' && animation.effect?.getComputedTiming().iterations !== Infinity);
    await Promise.race([Promise.all(running.map(animation => animation.finished.catch(() => undefined))), new Promise(resolve => setTimeout(resolve, 1000))]);
  });
  await page.waitForTimeout(60);
}

/**
 * Opens `path` with the session the state needs: signed in (the default),
 * signed out, or the read-only demo; and with the sidebar expanded (the
 * default) or collapsed, as this browser would remember it.
 */
async function open(page, path, { session = 'token', sidebar = 'expanded' } = {}) {
  if (!page.url().startsWith(baseUrl)) await page.goto(`${baseUrl}/__a11y__`, { waitUntil: 'domcontentloaded' });
  await page.evaluate(({ session, token, sidebar }) => {
    sessionStorage.clear();
    if (session === 'token') sessionStorage.setItem('rdns_api_token', token);
    if (session === 'demo') sessionStorage.setItem('rdns_demo_mode', 'true');
    if (sidebar === 'collapsed') localStorage.setItem('rdns_sidebar_collapsed', '1'); else localStorage.removeItem('rdns_sidebar_collapsed');
  }, { session, token: TOKEN, sidebar });
  await page.goto(`${baseUrl}${path}`, { waitUntil: 'domcontentloaded' });
}

const heading = (page, name) => page.getByRole('heading', { level: 1, name, exact: true }).waitFor();

async function loadEveryPage(page, t) {
  const more = page.getByRole('button', { name: t('loadMoreRecords') });
  while (await more.count() > 0) {
    const before = await page.locator('tr[data-record-id]').count();
    await more.click();
    await page.waitForFunction(count => document.querySelectorAll('tr[data-record-id]').length > count, before);
  }
}

async function openRecordDialog(page, t, zone, label) {
  await open(page, `/zones/${zone}`);
  await page.locator('tr[data-record-id]').first().waitFor();
  await page.getByRole('button', { name: label, exact: true }).click();
  return page.getByRole('dialog');
}

/* ------------------------------------------------------- pages and states */

/*
 * Every page and important state. `run(page, ctx)` brings the page into the
 * state from a fresh load; `only` limits a state to one viewport where it
 * exists only there (the navigation drawer is the phone layout).
 */
const STATES = [
  { id: 'sign-in', label: 'sign-in', async run(page, { t }) { await open(page, '/', { session: 'none' }); await heading(page, t('loginTitle')); } },
  { id: 'sign-in-expired', label: 'sign-in with the session expired message', async run(page, { t, mock }) {
    mock.forceOnce('GET', /^\/zones$/, 401, { error: 'Invalid token' });
    await open(page, '/');
    await page.locator('[data-session-expired]').waitFor();
    await heading(page, t('loginTitle'));
  } },
  { id: 'sign-in-error', label: 'sign-in with a rejected token', async run(page, { t, mock }) {
    await open(page, '/', { session: 'none' });
    mock.forceOnce('GET', /^\/zones$/, 401, { error: 'Invalid token' });
    await page.getByLabel(t('token')).fill('0'.repeat(64));
    await page.getByRole('button', { name: t('login') }).click();
    await page.locator('form [role="alert"]').waitFor();
  } },
  { id: 'sign-in-provider', label: 'sign-in with an identity provider, after it denied the sign-in', async run(page, { t, mock }) {
    mock.provider = 'Example ID';
    await open(page, '/login/callback?error=access_denied&state=unknown', { session: 'none' });
    await page.locator('[data-sso-error]').waitFor();
    await page.getByRole('button', { name: t('ssoSignIn', { name: 'Example ID' }) }).waitFor();
  } },
  { id: 'zones-limited', label: 'zones list of a person limited to zones', async run(page, { mock }) {
    mock.caller = { role: null, zones: [{ zone: 'small.example.test.', role: 'admin' }] };
    await open(page, '/');
    await page.locator('tr[data-zone-name]').first().waitFor();
    await page.locator('#primary-navigation a[href="/audit"]').waitFor({ state: 'detached' });
    assert.equal(await page.locator('#primary-navigation a[href="/audit"]').count(), 0, 'a person limited to zones is offered no server page');
  } },
  { id: 'dialog-end-session', label: 'end session confirmation', async run(page, { t }) {
    await open(page, '/settings');
    await page.getByRole('button', { name: `${t('sessionEnd')}: grace.example` }).click();
    await page.getByRole('alertdialog').waitFor();
  } },
  { id: 'demo', label: 'read-only demo with its banner', async run(page) { await open(page, '/', { session: 'demo' }); await page.locator('[data-demo-banner]').waitFor(); await page.locator('tr[data-zone-name]').first().waitFor(); } },
  { id: 'zones', label: 'zones list with data', async run(page) { await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor(); } },
  { id: 'shell-warning', label: 'zones list under the shell health warning banner', async run(page, { mock }) { mock.health = 'warnings'; await open(page, '/'); await page.locator('[data-health-warnings]').waitFor(); await page.locator('tr[data-zone-name]').first().waitFor(); } },
  { id: 'navigation-open', label: 'navigation drawer open', only: 'phone', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: t('openMenu') }).click();
    await page.getByRole('navigation', { name: t('navigation') }).getByRole('link').first().waitFor({ state: 'visible' });
  } },
  { id: 'zones-empty', label: 'zones list, empty', async run(page, { t, mock }) { mock.reset({ zones: 'empty' }); await open(page, '/'); await page.getByText(t('noZones')).waitFor(); } },
  { id: 'zones-no-match', label: 'zones list, filtered with no match', async run(page, { t }) { await open(page, '/?q=nothing-matches-this'); await page.getByText(t('noMatch')).waitFor(); } },
  { id: 'zone-many', label: 'zone detail with 150 records, every page loaded', async run(page, { t }) {
    await open(page, '/zones/bulk.example.test.'); await page.locator('tr[data-record-id]').first().waitFor(); await loadEveryPage(page, t);
  } },
  { id: 'zone-restarted', label: 'zone detail after a listing restart, with its notice', async run(page, { t }) {
    await open(page, '/zones/restart.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: t('loadMoreRecords') }).click();
    await page.locator('[data-list-restarted]').waitFor();
  } },
  { id: 'zone-inactive', label: 'inactive zone with the activation checklist', async run(page) { await open(page, '/zones/draft.example.test.'); await page.locator('[data-onboarding] [data-step="apex-ns"][data-state="pending"]').waitFor(); await page.locator('tr[data-record-id]').first().waitFor(); } },
  { id: 'dialog-create-zone', label: 'create zone dialog', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: t('newZone') }).click(); await page.getByRole('dialog', { name: t('createZone') }).waitFor();
  } },
  { id: 'dialog-create-zone-errors', label: 'create zone dialog with a field error from the server', async run(page, { t, mock }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: t('newZone') }).click();
    const dialog = page.getByRole('dialog', { name: t('createZone') });
    await dialog.getByLabel(t('zoneName')).fill('bad..name');
    await dialog.getByLabel(t('mname')).fill('ns1.example.test.');
    await dialog.getByLabel(t('rname')).fill('hostmaster.example.test.');
    mock.forceOnce('POST', /^\/zones$/, 400, { error: 'name: empty label in a domain name', field: 'name' });
    await dialog.getByRole('button', { name: t('createZone') }).click();
    await dialog.locator('[aria-invalid="true"]').first().waitFor();
  } },
  { id: 'dialog-delete-zone', label: 'delete zone confirmation', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: `${t('delete')} small.example.test.`, exact: true }).click(); await page.getByRole('alertdialog').waitFor();
  } },
  { id: 'dialog-record-new-structured', label: 'new record dialog for a structured type (SRV)', async run(page, { t }) {
    await open(page, '/zones/small.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: t('newRecord') }).click();
    const dialog = page.getByRole('dialog');
    await dialog.getByLabel(t('recordType')).fill('SRV');
    await dialog.locator('#record-rdata-port').waitFor();
  } },
  { id: 'dialog-record-edit-structured', label: 'edit record dialog for a structured type (MX)', async run(page, { t }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} small.example.test. MX`); await dialog.locator('#record-rdata-exchange').waitFor();
  } },
  { id: 'dialog-record-txt-text', label: 'edit TXT record dialog in text mode', async run(page, { t }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} small.example.test. TXT`); await dialog.locator('[data-txt-field="text"]').waitFor();
  } },
  { id: 'dialog-record-txt-dns', label: 'edit TXT record dialog in DNS format, several strings', async run(page, { t }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} _dmarc.small.example.test. TXT`); await dialog.locator('[data-txt-field="dns"]').waitFor(); await dialog.locator('[data-txt-warning]').waitFor();
  } },
  { id: 'dialog-record-errors', label: 'new record dialog with field errors shown', async run(page, { t }) {
    await open(page, '/zones/small.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: t('newRecord') }).click();
    const dialog = page.getByRole('dialog');
    await dialog.locator('#record-rdata-address').fill('not-an-address');
    await dialog.getByRole('button', { name: t('saveRecord') }).click();
    await dialog.locator('#record-rdata-error').waitFor();
  } },
  { id: 'dialog-soa', label: 'edit SOA dialog', async run(page, { t }) {
    await open(page, '/zones/small.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: t('editSoa') }).click(); await page.getByRole('dialog', { name: t('editSoa') }).waitFor();
  } },
  { id: 'dialog-delete-record', label: 'delete record confirmation', async run(page, { t }) {
    await open(page, '/zones/small.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: `${t('delete')} www.small.example.test. A`, exact: true }).click(); await page.getByRole('alertdialog').waitFor();
  } },
  { id: 'dialog-deactivate', label: 'deactivate zone confirmation', async run(page, { t }) {
    await open(page, '/zones/small.example.test.'); await page.locator('tr[data-record-id]').first().waitFor();
    await page.getByRole('button', { name: t('deactivateZone') }).click(); await page.getByRole('alertdialog').waitFor();
  } },
  { id: 'dialog-conflict', label: 'record dialog showing a 412 conflict', async run(page, { t, mock }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} www.small.example.test. A`);
    await dialog.locator('#record-rdata-address').fill('192.0.2.11');
    mock.forceOnce('PUT', /^\/zones\/small\.example\.test\/records\/\d+$/, 412, { error: 'The zone changed' });
    await dialog.getByRole('button', { name: t('saveRecord') }).click();
    await dialog.locator('[data-conflict-view] table').waitFor();
  } },
  { id: 'dialog-session-expired', label: 'record dialog asking to sign in again (session expired)', async run(page, { t, mock }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} www.small.example.test. A`);
    await dialog.locator('#record-rdata-address').fill('192.0.2.12');
    mock.forceOnce('PUT', /^\/zones\/small\.example\.test\/records\/\d+$/, 401, { error: 'Invalid token' });
    await dialog.getByRole('button', { name: t('saveRecord') }).click();
    await dialog.locator('[data-session-expired]').waitFor();
  } },
  { id: 'toast', label: 'zone detail with the save toast shown', async run(page, { t }) {
    const dialog = await openRecordDialog(page, t, 'small.example.test.', `${t('edit')} www.small.example.test. A`);
    await dialog.locator('#record-rdata-address').fill('192.0.2.13');
    await dialog.getByRole('button', { name: t('saveRecord') }).click();
    await dialog.waitFor({ state: 'detached' });
    await page.locator('[data-toast-region] [role="status"]').filter({ hasText: t('recordSaved') }).waitFor();
  } },
  { id: 'status-warning', label: 'status page with a health warning', async run(page, { t, mock }) { mock.health = 'warnings'; await open(page, '/status'); await heading(page, t('serverStatus')); await page.locator('[data-status-warnings]').waitFor(); await page.locator('[data-capability="server_version"]').waitFor(); } },
  { id: 'status-database-down', label: 'status page with the database unavailable', async run(page, { t, mock }) { mock.health = 'database-down'; await open(page, '/status'); await heading(page, t('serverStatus')); await page.locator('[data-health-degraded]').waitFor(); await page.locator('[data-capability="server_version"]').waitFor(); } },
  { id: 'forward-zones', label: 'forward zones', async run(page, { t }) { await open(page, '/forward-zones'); await heading(page, t('forwardZones')); await page.locator('tr[data-forward-zone]').first().waitFor(); } },
  { id: 'dialog-forward-zone-errors', label: 'edit forward zone dialog with a server error under its field', async run(page, { t, mock }) {
    await open(page, '/forward-zones');
    await page.getByRole('button', { name: `${t('edit')} partner.example.`, exact: true }).click();
    const dialog = page.getByRole('dialog', { name: t('editForwardZone') });
    await dialog.getByRole('button', { name: t('addForwardServer') }).click();
    await dialog.getByLabel(t('forwardAddress')).nth(1).fill('dns.example');
    mock.forceOnce('PUT', /^\/forward-zones\/partner\.example$/, 400, { error: 'the address must be an IP address, or IP:port', code: 'invalid_forwarder', field: 'forwarders.1.address', params: { forwarder: 2, forwarder_field: 'address' } });
    await dialog.getByRole('button', { name: t('save'), exact: true }).click();
    await dialog.locator('[aria-invalid="true"]').waitFor();
  } },
  { id: 'dialog-delete-forward-zone', label: 'delete forward zone confirmation', async run(page, { t }) {
    await open(page, '/forward-zones');
    await page.getByRole('button', { name: `${t('delete')} corp.example.`, exact: true }).click(); await page.getByRole('alertdialog').waitFor();
  } },
  { id: 'settings', label: 'settings', async run(page, { t }) { await open(page, '/settings'); await heading(page, t('settings')); await page.locator('table').waitFor(); } },
  { id: 'analytics', label: 'analytics', async run(page, { t }) { await open(page, '/analytics'); await heading(page, t('analytics')); await page.getByText(t('cacheHits'), { exact: true }).waitFor(); } },
  { id: 'import-preview', label: 'import with a preview', async run(page, { t }) {
    await open(page, '/import'); await heading(page, t('importZone'));
    await page.locator('input[type="file"]').setInputFiles({ name: 'imported.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(importDocument)) });
    await page.getByRole('button', { name: t('importReview') }).click();
    await page.locator('tr[data-preview-position]').first().waitFor();
  } },
  { id: 'palette-results', label: 'command palette open with page and zone results', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.keyboard.press('ControlOrMeta+K');
    await page.getByRole('combobox', { name: t('paletteTrigger') }).waitFor();
    // "st" matches a page in either language (Server status, Stato del server) and, on the server, every zone (".test.").
    await page.keyboard.type('st');
    await page.locator('[data-palette-option="zone"]').first().waitFor();
    await page.keyboard.press('ArrowDown');
  } },
  { id: 'palette-empty', label: 'command palette with no result', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.keyboard.press('ControlOrMeta+K');
    await page.getByRole('combobox', { name: t('paletteTrigger') }).waitFor();
    await page.keyboard.type('nothing-matches-this');
    await page.locator('[data-palette-status]').filter({ hasText: t('paletteNoResults') }).waitFor();
  } },
  { id: 'sidebar-collapsed', label: 'zones list with the sidebar collapsed to its icon rail', only: 'desktop', async run(page, { t }) {
    await open(page, '/'); await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: t('collapseSidebar') }).click();
    await page.locator('aside[data-collapsed]').waitFor();
  } },
  { id: 'zones-loading', label: 'zones list while its first page loads, with skeleton rows', async run(page, { mock }) {
    mock.hold('GET', /^\/zones$/);
    await open(page, '/');
    await page.locator('[data-table-skeleton] tr[data-skeleton-row]').first().waitFor();
  } },
];

/* --------------------------------------------------------- 1. axe audit */

function describeViolation(violation) {
  const nodes = violation.nodes.slice(0, 5).map(node => `${node.target.join(' ')}: ${node.failureSummary?.replace(/\s+/g, ' ')}`).join(' | ');
  return `${violation.id} (${violation.impact}) ${violation.help}; ${violation.nodes.length} node(s): ${nodes}`;
}

async function newContext(browser, { theme = 'light', locale = 'en', viewport = 'desktop', reducedMotion = 'reduce' } = {}) {
  const context = await browser.newContext({ viewport: VIEWPORTS[viewport], reducedMotion, locale: locale === 'it' ? 'it-IT' : 'en-US' });
  context.setDefaultTimeout(10_000);
  const mock = new MockApi();
  await context.route('**/api/**', route => mock.handle(route));
  await context.addInitScript(({ theme, locale }) => {
    localStorage.setItem('rdns_theme', theme);
    localStorage.setItem('rdns_locale', locale);
  }, { theme, locale });
  const page = await context.newPage();
  return { context, page, mock, t: translator(locale) };
}

/*
 * WCAG 1.4.3 for the text nodes axe marks "needs review" because their
 * background could not be determined (text in a dialog or the navigation
 * drawer, which sit over the page). The text colour is composited over the
 * element's own stack of background colours up to the first opaque one, with
 * every ancestor's opacity applied; the ratio must be 4.5:1, or 3:1 for large
 * text (24 px, or 18.66 px bold). A background image, or no opaque background
 * at all, cannot be measured and is reported as a failure.
 */
const CONTRAST_FALLBACK = targets => {
  // Any CSS colour (rgb, oklab from colour-mix, ...) as sRGB, read back from a one-pixel canvas.
  const canvas = document.createElement('canvas');
  canvas.width = 1;
  canvas.height = 1;
  const context = canvas.getContext('2d', { willReadFrequently: true });
  const parse = value => {
    context.clearRect(0, 0, 1, 1);
    context.fillStyle = 'rgba(0, 0, 0, 0)';
    context.fillStyle = value;
    context.fillRect(0, 0, 1, 1);
    const [r, g, b, a] = context.getImageData(0, 0, 1, 1).data;
    return { r, g, b, a: a / 255 };
  };
  const over = (top, bottom) => ({ r: top.r * top.a + bottom.r * (1 - top.a), g: top.g * top.a + bottom.g * (1 - top.a), b: top.b * top.a + bottom.b * (1 - top.a), a: 1 });
  const luminance = color => [color.r, color.g, color.b].map(value => value / 255).map(value => value <= 0.04045 ? value / 12.92 : ((value + 0.055) / 1.055) ** 2.4).reduce((sum, value, index) => sum + value * [0.2126, 0.7152, 0.0722][index], 0);
  const ratio = (a, b) => (Math.max(luminance(a), luminance(b)) + 0.05) / (Math.min(luminance(a), luminance(b)) + 0.05);
  const problems = [];
  let checked = 0;
  for (const target of targets) {
    const element = document.querySelector(target.join(' '));
    if (!element || element.closest(':disabled, [aria-disabled="true"]')) continue;
    const layers = [];
    let opacity = 1;
    let blocked = null;
    for (let node = element; node; node = node.parentElement) {
      const style = getComputedStyle(node);
      opacity *= Number(style.opacity);
      if (style.backgroundImage !== 'none') { blocked = `a background image on ${node.tagName.toLowerCase()}`; break; }
      const color = parse(style.backgroundColor);
      if (color && color.a > 0) { layers.push(color); if (color.a >= 1) break; }
    }
    if (!blocked && (!layers.length || layers.at(-1).a < 1)) blocked = 'no opaque background';
    if (blocked) { problems.push(`${target.join(' ')}: cannot be measured (${blocked})`); continue; }
    let background = layers.pop();
    while (layers.length) background = over(layers.pop(), background);
    const style = getComputedStyle(element);
    const text = parse(style.color);
    const foreground = over({ ...text, a: text.a * opacity }, background);
    const size = parseFloat(style.fontSize);
    const large = size >= 24 || (size >= 18.66 && Number(style.fontWeight) >= 700);
    const value = ratio(foreground, background);
    checked += 1;
    if (value < (large ? 3 : 4.5)) problems.push(`${target.join(' ')}: ${value.toFixed(2)}:1, needs ${large ? 3 : 4.5}:1 (${style.color} on ${style.backgroundColor === 'rgba(0, 0, 0, 0)' ? 'its background' : style.backgroundColor})`);
  }
  return { checked, problems };
};

/** Runs `task` over `items`, at most `limit` at a time (each in its own browser context). */
async function pool(items, limit, task) {
  const queue = [...items];
  await Promise.all(Array.from({ length: Math.min(limit, queue.length) }, async () => {
    while (queue.length) await task(queue.shift());
  }));
}

async function axeAudit(browser) {
  const clean = new Map(STATES.map(state => [state.id, []]));
  const incomplete = new Map();
  const reviewed = { count: 0 };
  const combinations = THEMES.flatMap(theme => LOCALES.flatMap(locale => Object.keys(VIEWPORTS).map(viewport => ({ theme, locale, viewport }))));
  await pool(combinations, PARALLEL, async ({ theme, locale, viewport }) => {
    const { context, page, mock, t } = await newContext(browser, { theme, locale, viewport });
    try {
      for (const state of STATES) {
        if (state.only && state.only !== viewport) continue;
        const where = `${state.label} [${theme}, ${locale}, ${VIEWPORTS[viewport].width} px]`;
        mock.reset();
        try {
          await state.run(page, { t, mock });
          await settle(page);
          const isDark = await page.evaluate(() => document.documentElement.classList.contains('dark'));
          const lang = await page.evaluate(() => document.documentElement.lang);
          if (isDark !== (theme === 'dark') || lang !== locale) throw new Error(`rendered as ${isDark ? 'dark' : 'light'}, lang ${lang}`);
          const result = await new AxeBuilder({ page }).withTags(AXE_TAGS).analyze();
          for (const violation of result.violations) fail('axe', `${where}: ${describeViolation(violation)}`);
          if (result.violations.length === 0) clean.get(state.id).push(where);
          // Contrast axe could not decide (text over a dialog's or the drawer's layer) is measured here, never left unchecked.
          const undecided = result.incomplete.filter(item => item.id === 'color-contrast').flatMap(item => item.nodes.map(node => node.target));
          if (undecided.length) {
            const measured = await page.evaluate(CONTRAST_FALLBACK, undecided);
            reviewed.count += measured.checked;
            for (const problem of measured.problems) fail('axe', `${where}: color-contrast (measured by the audit where axe could not decide) ${problem}`);
          }
          for (const item of result.incomplete.filter(entry => entry.id !== 'color-contrast')) {
            const entry = incomplete.get(item.id) ?? { nodes: 0, samples: new Set() };
            entry.nodes += item.nodes.length;
            for (const node of item.nodes.slice(0, 2)) if (entry.samples.size < 8) entry.samples.add(`${state.id} ${theme}: ${node.target.join(' ')} (${node.any[0]?.message ?? ''})`);
            incomplete.set(item.id, entry);
          }
          if (mock.unexpected.length) fail('axe', `${where}: unmocked API requests ${mock.unexpected.join(', ')}`);
        } catch (error) {
          fail('axe', `${where}: could not reach the state: ${error.message.split('\n')[0]}`);
        }
      }
    } finally {
      await context.close();
    }
  });
  console.log(`  color-contrast: ${reviewed.count} text node(s) axe could not decide were measured by the audit's own contrast check`);
  for (const [id, entry] of incomplete) console.log(`  axe needs review: ${id}, ${entry.nodes} node(s); ${[...entry.samples].join(' | ')}`);
  for (const state of STATES) {
    const expected = THEMES.length * LOCALES.length * (state.only ? 1 : Object.keys(VIEWPORTS).length);
    if (clean.get(state.id).length === expected) {
      console.log(`PASS UI-006 axe WCAG 2.2 AA zero violations: ${state.label} (light and dark, en and it, ${state.only ? `${VIEWPORTS[state.only].width}` : '1440 and 390'} px)`);
    }
  }
}

/* ------------------------------------------- 2. keyboard and focus checks */

/*
 * Walks the tab order from the top of a freshly loaded page (or from inside an
 * open dialog). For each stop it records whether a focus indicator is drawn:
 * an outline, or a box-shadow (the focus ring) that the control does not have
 * when unfocused (2.4.7); and whether the control can be seen at all, i.e. at
 * least one of five points of its box is not covered by another element, such
 * as a sticky header, a banner or a toast (2.4.11). The walk ends at the end
 * of the document (focus on <body>) or when it wraps to its first stop; any
 * other repeated stop before that is a keyboard trap (2.1.2).
 */
const WALK_STEP = async () => {
  // Focus rings fade in and out with a transition (0.01 ms under reduced motion): read the styles once every
  // transition the Tab started has finished.
  await new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)));
  const running = document.getAnimations().filter(animation => animation.playState !== 'finished' && animation.effect?.getComputedTiming().iterations !== Infinity);
  await Promise.race([Promise.all(running.map(animation => animation.finished.catch(() => undefined))), new Promise(resolve => setTimeout(resolve, 1000))]);
  const walk = window.__a11yWalk ??= { stops: [], seen: new Set(), previous: null, problems: [] };
  const describe = element => {
    if (!element || element === document.body) return '<body>';
    const name = (element.getAttribute('aria-label') || element.innerText || element.getAttribute('placeholder') || element.getAttribute('name') || element.id || '').trim().replace(/\s+/g, ' ').slice(0, 50);
    return `${element.tagName.toLowerCase()}${element.type ? `[type=${element.type}]` : ''} "${name}"`;
  };
  const styles = element => {
    const style = getComputedStyle(element);
    return { outlineStyle: style.outlineStyle, outlineWidth: parseFloat(style.outlineWidth) || 0, outlineColor: style.outlineColor, boxShadow: style.boxShadow, textDecoration: style.textDecorationLine };
  };
  const visibleColor = color => !/rgba\([^)]*,\s*0\)$/.test(color) && color !== 'transparent';
  const indicated = (focused, unfocused) => {
    if (focused.outlineStyle !== 'none' && focused.outlineWidth >= 1 && visibleColor(focused.outlineColor)) return true;
    const shadow = focused.boxShadow !== 'none' && /rgb/.test(focused.boxShadow) && focused.boxShadow.replace(/rgba\([^)]*,\s*0\)[^,]*(,|$)/g, '').trim() !== '';
    return shadow && (!unfocused || focused.boxShadow !== unfocused.boxShadow);
  };
  if (walk.previous && walk.previous.element !== document.activeElement) {
    const { element, focused, label } = walk.previous;
    const unfocused = element.isConnected ? styles(element) : null;
    if (!indicated(focused, unfocused)) walk.problems.push(`2.4.7 no visible focus indicator on ${label} (focused: outline ${focused.outlineStyle} ${focused.outlineWidth}px ${focused.outlineColor}, box-shadow ${focused.boxShadow}; unfocused box-shadow ${unfocused?.boxShadow ?? 'n/a'})`);
  }
  const element = document.activeElement;
  if (!element || element === document.body || element === document.documentElement) { walk.previous = null; return { end: 'body' }; }
  const label = describe(element);
  if (walk.seen.has(element)) {
    walk.previous = null;
    return element === walk.stops[0] ? { end: 'wrap' } : { end: 'trap', label };
  }
  walk.seen.add(element);
  walk.stops.push(element);
  const rect = element.getBoundingClientRect();
  const points = [[rect.left + rect.width / 2, rect.top + rect.height / 2], [rect.left + 2, rect.top + 2], [rect.right - 2, rect.top + 2], [rect.left + 2, rect.bottom - 2], [rect.right - 2, rect.bottom - 2]];
  const inside = points.filter(([x, y]) => x >= 0 && y >= 0 && x < innerWidth && y < innerHeight);
  const hits = inside.map(([x, y]) => document.elementFromPoint(x, y));
  const shown = hits.some(hit => hit && (hit === element || element.contains(hit) || (hit.tagName === 'LABEL' && hit.contains(element))));
  if (!shown) walk.problems.push(`2.4.11 focused ${label} is entirely hidden${hits[0] ? ` by ${describe(hits[0])}` : ' (outside the viewport)'}`);
  walk.previous = { element, focused: styles(element), label };
  return { label };
};

async function walkTabOrder(page, where, { limit = 450 } = {}) {
  await page.evaluate(() => { delete window.__a11yWalk; });
  const labels = [];
  let end = null;
  for (let step = 0; step < limit && !end; step += 1) {
    await page.keyboard.press('Tab');
    const result = await page.evaluate(WALK_STEP);
    if (result.end === 'trap') fail('keyboard', `${where}: focus returned to ${result.label} before the end of the tab order: a keyboard trap`);
    if (result.end) end = result.end; else labels.push(result.label);
  }
  if (!end) fail('keyboard', `${where}: the tab order did not end within ${limit} stops`);
  console.log(`  ${where}: ${labels.length} tab stops walked, ended by ${end ?? 'limit'}`);
  const problems = await page.evaluate(() => window.__a11yWalk.problems);
  for (const problem of problems) fail('focus', `${where}: ${problem}`);
  return { labels, end };
}

/** Presses Tab until the focused element matches, at most `limit` times. */
async function tabTo(page, predicate, arg, limit = 400) {
  for (let step = 0; step < limit; step += 1) {
    await page.keyboard.press('Tab');
    if (await page.evaluate(predicate, arg)) return;
  }
  throw new Error(`no tab stop matched ${predicate.toString().slice(0, 120)} ${JSON.stringify(arg)}`);
}
const focusedText = (page) => page.evaluate(() => (document.activeElement?.getAttribute('aria-label') || document.activeElement?.textContent || '').trim());
const isButton = name => document.activeElement?.tagName === 'BUTTON' && ((document.activeElement.getAttribute('aria-label') || document.activeElement.textContent || '').trim() === name);

/** Pages whose whole tab order is walked, and dialogs whose tab cycle is walked, at both widths. */
const WALK_PAGES = [
  { label: 'zones list', path: '/', ready: page => page.locator('tr[data-zone-name]').first().waitFor() },
  { label: 'zone detail', path: '/zones/small.example.test.', ready: page => page.locator('tr[data-record-id]').first().waitFor() },
  { label: 'inactive zone with its checklist', path: '/zones/draft.example.test.', ready: page => page.locator('[data-onboarding] [data-step="apex-ns"][data-state="pending"]').waitFor() },
  { label: 'status page with the health warning banner', path: '/status', health: 'warnings', ready: page => page.locator('[data-capability="server_version"]').waitFor() },
  { label: 'forward zones', path: '/forward-zones', ready: page => page.locator('tr[data-forward-zone]').first().waitFor() },
  { label: 'settings', path: '/settings', ready: page => page.locator('table').waitFor() },
  { label: 'analytics', path: '/analytics', ready: page => page.locator('[data-capability], h2').first().waitFor() },
  { label: 'import page with a preview', path: '/import', ready: async (page, t) => {
    await page.locator('input[type="file"]').setInputFiles({ name: 'imported.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(importDocument)) });
    await page.getByRole('button', { name: t('importReview') }).click();
    await page.locator('tr[data-preview-position]').first().waitFor();
    await page.evaluate(() => { document.activeElement?.blur(); window.scrollTo(0, 0); });
  } },
];
const WALK_DIALOGS = [
  { label: 'new forward zone dialog', path: '/forward-zones', open: async (page, t) => { await page.getByRole('button', { name: t('newForwardZone') }).click(); } },
  { label: 'create zone dialog', path: '/', open: async (page, t) => { await page.getByRole('button', { name: t('newZone') }).click(); } },
  { label: 'new record dialog (SRV)', path: '/zones/small.example.test.', open: async (page, t) => { await page.getByRole('button', { name: t('newRecord') }).click(); await page.getByRole('dialog').getByLabel(t('recordType')).fill('SRV'); } },
  { label: 'edit TXT record dialog', path: '/zones/small.example.test.', open: async (page, t) => { await page.getByRole('button', { name: `${t('edit')} small.example.test. TXT`, exact: true }).click(); } },
  { label: 'edit SOA dialog', path: '/zones/small.example.test.', open: async (page, t) => { await page.getByRole('button', { name: t('editSoa') }).click(); } },
  { label: 'delete record confirmation', path: '/zones/small.example.test.', open: async (page, t) => { await page.getByRole('button', { name: `${t('delete')} www.small.example.test. A`, exact: true }).click(); } },
];

async function focusAndTrapChecks(browser) {
  const before = failures.length;
  for (const viewport of Object.keys(VIEWPORTS)) {
    const { context, page, mock, t } = await newContext(browser, { viewport });
    try {
      for (const target of WALK_PAGES) {
        const where = `${target.label} [${VIEWPORTS[viewport].width} px]`;
        mock.reset({ health: target.health ?? 'ok' });
        await open(page, target.path);
        await target.ready(page, t);
        await settle(page);
        await walkTabOrder(page, where);
      }
      for (const dialog of WALK_DIALOGS) {
        const where = `${dialog.label} [${VIEWPORTS[viewport].width} px]`;
        mock.reset();
        await open(page, dialog.path);
        await page.locator('tr').nth(1).waitFor();
        await dialog.open(page, t);
        const layer = page.locator('[data-modal-layer]');
        await layer.waitFor();
        await settle(page);
        const { end, labels } = await walkTabOrder(page, where);
        if (end !== 'wrap') fail('keyboard', `${where}: the dialog's tab cycle ended at ${end} instead of wrapping inside the dialog`);
        const outside = await page.evaluate(() => !document.activeElement?.closest('[data-modal-layer]'));
        if (outside) fail('keyboard', `${where}: focus left the dialog`);
        if (labels.length === 0) fail('keyboard', `${where}: the dialog has no tab stop`);
        await page.keyboard.press('Escape');
        await layer.waitFor({ state: 'detached', timeout: 3000 }).catch(() => fail('keyboard', `${where}: Escape did not close the dialog`));
      }
    } finally {
      await context.close();
    }
  }
  if (failures.length === before) {
    console.log('PASS UI-006 every tab stop shows a focus indicator (WCAG 2.4.7) and is not hidden by the sticky header, banners or toasts (2.4.11) on the zones list, a zone, an inactive zone with its checklist, the status page with the warning banner, settings, analytics, the import preview and five dialogs, at 1440 and 390 px');
    console.log('PASS UI-006 no keyboard trap outside the modals: every page tab order runs to its end, every dialog keeps focus in a cycle and Escape closes it (WCAG 2.1.2), at 1440 and 390 px');
  }
}

/* The skip link (2.4.1, backlog UX-22): first tab stop, visible when focused, and it moves focus past the navigation to the page content. */
async function skipLinkCheck(browser) {
  const before = failures.length;
  for (const viewport of Object.keys(VIEWPORTS)) {
    const { context, page, t } = await newContext(browser, { viewport });
    try {
      for (const [path, ready] of [['/', 'tr[data-zone-name]'], ['/zones/small.example.test.', 'tr[data-record-id]'], ['/settings', 'table']]) {
        const where = `${path} [${VIEWPORTS[viewport].width} px]`;
        await open(page, path);
        await page.locator(ready).first().waitFor();
        await settle(page);
        await page.keyboard.press('Tab');
        const link = await page.evaluate(() => {
          const element = document.activeElement;
          const rect = element.getBoundingClientRect();
          return { tag: element.tagName, href: element.getAttribute('href'), text: (element.textContent.trim() || element.getAttribute('aria-label') || '').trim(), width: rect.width, height: rect.height, top: rect.top, left: rect.left };
        });
        if (link.tag !== 'A' || !link.href?.startsWith('#') || link.text !== t('skipToContent')) { fail('skip-link', `${where}: the first tab stop is ${link.tag} "${link.text}", not the skip link "${t('skipToContent')}"`); continue; }
        if (link.width < MIN_TARGET || link.height < MIN_TARGET || link.top < 0 || link.left < 0) fail('skip-link', `${where}: the focused skip link is not visible in the viewport (${Math.round(link.width)} x ${Math.round(link.height)} at ${Math.round(link.left)}, ${Math.round(link.top)})`);
        await page.keyboard.press('Enter');
        const target = await page.evaluate(href => {
          const main = document.querySelector(href);
          return { exists: Boolean(main), focused: Boolean(main && (document.activeElement === main || main.contains(document.activeElement))), inNavigation: Boolean(document.activeElement?.closest('nav, aside')) };
        }, link.href);
        if (!target.exists || !target.focused) fail('skip-link', `${where}: Enter on the skip link did not move focus to ${link.href}`);
        await page.keyboard.press('Tab');
        const next = await page.evaluate(href => ({ inContent: Boolean(document.querySelector(href)?.contains(document.activeElement)), inNavigation: Boolean(document.activeElement?.closest('nav, aside')) }), link.href);
        if (!next.inContent || next.inNavigation) fail('skip-link', `${where}: the tab stop after the skip link is not in the page content`);
      }
    } finally {
      await context.close();
    }
  }
  if (failures.length === before) console.log('PASS UI-006 the skip link is the first tab stop, is visible when focused, and moves focus past the navigation and Sign out to the page content (WCAG 2.4.1, UX-22) at 1440 and 390 px');
}

/* Keyboard alone completes the main flows against the mock API, which records each write. */
async function keyboardFlows(browser) {
  const before = failures.length;
  const { context, page, mock, t } = await newContext(browser, { viewport: 'desktop' });
  const step = async (name, action) => {
    try { await action(); } catch (error) { fail('keyboard-flow', `${name}: ${error.message.split('\n')[0]}`); throw error; }
  };
  const selectAll = async () => page.keyboard.press('ControlOrMeta+A');
  try {
    mock.reset();
    await open(page, '/');
    await page.locator('tr[data-zone-name]').first().waitFor();
    const zone = 'kbd.example.test.';
    await step('create zone', async () => {
      await tabTo(page, isButton, t('newZone'));
      await page.keyboard.press('Enter');
      await page.getByRole('dialog', { name: t('createZone') }).waitFor();
      await page.keyboard.type(zone);
      await page.keyboard.press('Tab');
      await page.keyboard.type('ns1.example.net.');
      await page.keyboard.press('Tab');
      await page.keyboard.type('hostmaster.example.net.');
      await page.keyboard.press('Enter');
      await heading(page, zone);
      assert.ok(mock.zones.has(zone), 'the zone was not created');
    });
    await step('add apex NS from the checklist', async () => {
      await tabTo(page, isButton, t('addApexNs'));
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor();
      await page.keyboard.type('ns1.example.net.');
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor({ state: 'detached' });
      assert.ok(mock.records.get(zone).some(record => record.rtype === 'NS' && record.name === zone && record.rdata === 'ns1.example.net.'), 'the apex NS was not created');
    });
    await step('activate', async () => {
      await page.locator('[data-onboarding] [data-step="apex-ns"][data-state="done"]').waitFor();
      await tabTo(page, isButton, t('activateZone'));
      await page.keyboard.press('Enter');
      await page.locator('[data-zone-state="active"]').waitFor();
      assert.equal(mock.zones.get(zone).active, true, 'the zone was not activated');
    });
    await step('add record', async () => {
      await tabTo(page, isButton, t('newRecord'));
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor();
      await selectAll();
      await page.keyboard.type(`www.${zone}`);
      await tabTo(page, () => document.activeElement?.id === 'record-rdata-address');
      await page.keyboard.type('192.0.2.44');
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor({ state: 'detached' });
      assert.ok(mock.records.get(zone).some(record => record.rtype === 'A' && record.name === `www.${zone}` && record.rdata === '192.0.2.44'), 'the A record was not created');
    });
    await step('edit record', async () => {
      await page.locator('tr[data-record-id]').filter({ hasText: `www.${zone}` }).waitFor();
      await tabTo(page, isButton, `${t('edit')} www.${zone} A`);
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor();
      await tabTo(page, () => document.activeElement?.getAttribute('type') === 'number');
      await selectAll();
      await page.keyboard.type('600');
      await page.keyboard.press('Enter');
      await page.getByRole('dialog').waitFor({ state: 'detached' });
      assert.equal(mock.records.get(zone).find(record => record.rtype === 'A').ttl, 600, 'the TTL was not saved');
    });
    await step('delete record with confirmation', async () => {
      await tabTo(page, isButton, `${t('delete')} www.${zone} A`);
      await page.keyboard.press('Enter');
      await page.getByRole('alertdialog').waitFor();
      await tabTo(page, isButton, t('delete'), 5);
      await page.keyboard.press('Enter');
      await page.getByRole('alertdialog').waitFor({ state: 'detached' });
      assert.ok(!mock.records.get(zone).some(record => record.rtype === 'A'), 'the A record was not deleted');
      assert.notEqual(await focusedText(page), '', 'focus fell back to the document after the delete');
    });
  } catch {
    // The failing step is already reported.
  } finally {
    await context.close();
  }
  if (failures.length === before) console.log('PASS UI-006 keyboard alone creates a zone, adds the apex NS from the checklist, activates the zone, adds, edits and deletes (with confirmation) a record, each write reaching the API (WCAG 2.1.1)');
}

/* ------------------------------------------------------- reduced motion */

const MOTION_SCAN = threshold => {
  const seconds = value => value.split(',').map(part => part.trim()).map(part => part.endsWith('ms') ? parseFloat(part) : parseFloat(part) * 1000);
  const found = [];
  const check = (element, pseudo) => {
    const style = getComputedStyle(element, pseudo);
    const name = `${element.tagName.toLowerCase()}${element.className && typeof element.className === 'string' ? `.${element.className.trim().split(/\s+/).slice(0, 4).join('.')}` : ''}${pseudo ?? ''}`;
    if (style.transitionProperty !== 'none' && Math.max(...seconds(style.transitionDuration)) > threshold) found.push(`${name} transition ${style.transitionProperty} ${style.transitionDuration}`);
    if (style.animationName !== 'none' && Math.max(...seconds(style.animationDuration)) > threshold) found.push(`${name} animation ${style.animationName} ${style.animationDuration}`);
  };
  for (const element of document.querySelectorAll('*')) { check(element); check(element, '::before'); check(element, '::after'); }
  if (getComputedStyle(document.documentElement).scrollBehavior === 'smooth') found.push('html scroll-behavior smooth');
  return [...new Set(found)];
};

async function reducedMotionCheck(browser) {
  const before = failures.length;
  const { context, page, mock, t } = await newContext(browser, { viewport: 'desktop', reducedMotion: 'reduce' });
  try {
    const scan = async where => {
      const moving = await page.evaluate(MOTION_SCAN, MOTION_THRESHOLD_MS);
      for (const item of moving.slice(0, 10)) fail('reduced-motion', `${where}: ${item} with prefers-reduced-motion: reduce`);
    };
    for (const id of ['zones', 'zone-inactive', 'status-warning', 'settings', 'analytics', 'import-preview', 'dialog-record-edit-structured', 'dialog-delete-record', 'toast']) {
      const state = STATES.find(candidate => candidate.id === id);
      mock.reset();
      await state.run(page, { t, mock });
      await page.mouse.move(5, 5);
      await scan(state.label);
    }
    // The pages again with the focus on a control: focus rings and hover colours are transitions too.
    await open(page, '/zones/small.example.test.');
    await page.locator('tr[data-record-id]').first().waitFor();
    for (let index = 0; index < 12; index += 1) await page.keyboard.press('Tab');
    await scan('zone detail with a focused control');
  } finally {
    await context.close();
  }
  if (failures.length === before) console.log(`PASS UI-006 with prefers-reduced-motion: reduce no transition or animation lasts more than ${MOTION_THRESHOLD_MS} ms on the zones list, an inactive zone, the status page, settings, analytics, the import preview, two dialogs and a toast, and scrolling is not smooth`);
}

/* ---------------------------------------------------------- target size */

/*
 * WCAG 2.5.8: each pointer target is at least 24 x 24 CSS px, or one of the
 * exceptions holds. Spacing: a 24 px circle centred on an undersized target
 * meets no other target and no other undersized target's circle. Inline: the
 * target is in a sentence (inline, with text of its own block around it).
 * User agent control: a native checkbox or radio the author did not size,
 * whose label is then measured as its target when it has one.
 */
const TARGET_SCAN = min => {
  const selector = 'a[href], button, input:not([type="hidden"]), select, textarea, summary, [role="button"], [role="link"], [role="checkbox"], [role="radio"], [role="tab"], [tabindex]:not([tabindex="-1"])';
  const describe = element => `${element.tagName.toLowerCase()} "${(element.getAttribute('aria-label') || element.textContent || element.getAttribute('placeholder') || element.getAttribute('type') || '').trim().replace(/\s+/g, ' ').slice(0, 40)}"`;
  const targets = [];
  for (const element of document.querySelectorAll(selector)) {
    if (element.closest('[inert], [aria-hidden="true"]')) continue;
    const style = getComputedStyle(element);
    if (style.visibility === 'hidden' || style.display === 'none') continue;
    let box = element.getBoundingClientRect();
    if (box.width <= 1 || box.height <= 1) continue;
    let exempt = null;
    if (element.matches('input[type="checkbox"], input[type="radio"]')) {
      const label = element.closest('label');
      if (label) box = label.getBoundingClientRect(); else exempt = 'native control sized by the user agent';
    }
    if (style.display === 'inline' && element.tagName === 'A') {
      const block = element.parentElement;
      const own = (block?.textContent ?? '').replace(element.textContent ?? '', '').trim();
      if (own.length > 0) exempt = 'inline in a sentence';
    }
    targets.push({ element, box: { left: box.left + scrollX, top: box.top + scrollY, right: box.right + scrollX, bottom: box.bottom + scrollY, width: box.width, height: box.height }, exempt });
  }
  const center = box => [(box.left + box.right) / 2, (box.top + box.bottom) / 2];
  const distanceToBox = ([x, y], box) => Math.hypot(Math.max(box.left - x, 0, x - box.right), Math.max(box.top - y, 0, y - box.bottom));
  const small = targets.filter(target => !target.exempt && (target.box.width < min - 0.01 || target.box.height < min - 0.01));
  const problems = [];
  for (const target of small) {
    const point = center(target.box);
    const near = targets.find(other => other !== target && !other.element.contains(target.element) && !target.element.contains(other.element)
      && (small.includes(other) ? Math.hypot(point[0] - center(other.box)[0], point[1] - center(other.box)[1]) < min : distanceToBox(point, other.box) < min / 2));
    if (near) problems.push(`${describe(target.element)} is ${Math.round(target.box.width)} x ${Math.round(target.box.height)} px and its 24 px circle meets ${describe(near.element)}`);
  }
  const exempt = targets.filter(target => target.exempt).map(target => target.exempt);
  return { count: targets.length, spaced: small.length - problems.length, inline: exempt.filter(reason => reason.startsWith('inline')).length, agent: exempt.filter(reason => reason.startsWith('native')).length, problems };
};

async function targetSizeCheck(browser) {
  const before = failures.length;
  const totals = { count: 0, spaced: 0, inline: 0, agent: 0 };
  for (const viewport of Object.keys(VIEWPORTS)) {
    const { context, page, mock, t } = await newContext(browser, { viewport });
    try {
      for (const state of STATES) {
        if (state.only && state.only !== viewport) continue;
        mock.reset();
        await state.run(page, { t, mock });
        await settle(page);
        const { problems, ...counts } = await page.evaluate(TARGET_SCAN, MIN_TARGET);
        for (const key of Object.keys(totals)) totals[key] += counts[key];
        for (const problem of problems) fail('target-size', `${state.label} [${VIEWPORTS[viewport].width} px]: ${problem}`);
      }
    } finally {
      await context.close();
    }
  }
  console.log(`  target size: ${totals.count} targets measured; under 24 px but passing by the spacing exception ${totals.spaced}, inline ${totals.inline}, user agent ${totals.agent}`);
  if (totals.count === 0) fail('target-size', 'no pointer target was measured');
  if (failures.length === before) console.log('PASS UI-006 every pointer target on every audited page and state is at least 24 x 24 CSS px or meets a WCAG 2.5.8 exception (spacing, inline, user agent), at 1440 and 390 px');
}

/* --------------------------------------------------------- live regions */

/** Whether the element is in a live region: aria-live polite or assertive, or role status, alert or log, on it or an ancestor. */
const IN_LIVE_REGION = element => {
  for (let node = element; node; node = node.parentElement) {
    if (['polite', 'assertive'].includes(node.getAttribute('aria-live'))) return true;
    if (['status', 'alert', 'log'].includes(node.getAttribute('role'))) return true;
  }
  return false;
};

async function liveRegionCheck(browser) {
  const before = failures.length;
  const { context, page, mock, t } = await newContext(browser, { viewport: 'desktop' });
  const expectLive = async (where, selector) => {
    const ok = await page.locator(selector).first().evaluate(IN_LIVE_REGION);
    if (!ok) fail('live-region', `${where}: ${selector} is not in a live region (aria-live, or role status, alert or log)`);
  };
  try {
    // The list count is announced as rows load: its region exists before "Load more" changes it.
    mock.reset();
    await open(page, '/zones/bulk.example.test.');
    await page.locator('[data-list-count]').waitFor();
    await expectLive('record list count', '[data-list-count]');
    await page.locator('[data-list-count]').evaluate(element => { element.dataset.a11yBefore = '1'; });
    await page.getByRole('button', { name: t('loadMoreRecords') }).click();
    await page.waitForFunction(() => document.querySelectorAll('tr[data-record-id]').length === 150);
    if (!await page.locator('[data-list-count][data-a11y-before]').count()) fail('live-region', 'record list count: the live region was replaced instead of updated, so the change may not be announced');
    await expectLive('record list count after Load more', '[data-list-count]');
    // Restart notice.
    await STATES.find(state => state.id === 'zone-restarted').run(page, { t, mock });
    await expectLive('listing restart notice', '[data-list-restarted]');
    // Toast.
    mock.reset();
    await STATES.find(state => state.id === 'toast').run(page, { t, mock });
    const toast = page.locator('[data-toast-region] div').filter({ hasText: t('recordSaved') }).last();
    const toastLive = await toast.evaluate(IN_LIVE_REGION);
    if (!toastLive) fail('live-region', 'the save toast is not in a live region');
    // Health banner: the live region is on the page before the warnings arrive, and the banner appears inside it.
    mock.reset({ health: 'ok' });
    await open(page, '/status');
    await page.locator('[data-capability="server_version"]').waitFor();
    // The region must already be on the page, empty and polite, before any warning arrives.
    const region = await page.evaluate(() => {
      const found = document.querySelector('main [data-health-live]');
      if (!found || found.getAttribute('aria-live') !== 'polite' || found.children.length > 0) return false;
      found.dataset.a11yHealth = '1';
      return true;
    });
    if (!region) fail('live-region', 'health banner: no empty polite live region waits for the warnings before they arrive');
    mock.health = 'warnings';
    await page.getByRole('button', { name: t('refreshStats') }).click();
    await page.locator('[data-health-warnings]').waitFor();
    if (!await page.locator('[data-a11y-health] [data-health-warnings]').count()) fail('live-region', 'health banner: the warnings did not appear inside the live region that was already on the page');
    // Database unavailable on the status page: announced.
    mock.health = 'database-down';
    await page.getByRole('button', { name: t('refreshStats') }).click();
    await page.locator('[data-health-degraded]').waitFor();
    await expectLive('database unavailable notice on the status page', '[data-health-degraded]');
    // Session expired in a dialog, and the field error of a failed save.
    mock.reset();
    await STATES.find(state => state.id === 'dialog-session-expired').run(page, { t, mock });
    await expectLive('session expired notice in a dialog', '[data-session-expired] p');
    mock.reset();
    await STATES.find(state => state.id === 'dialog-record-errors').run(page, { t, mock });
    await expectLive('record field error', '#record-rdata-error');
  } catch (error) {
    fail('live-region', `could not reach a state: ${error.message.split('\n')[0]}`);
  } finally {
    await context.close();
  }
  if (failures.length === before) console.log('PASS UI-006 status messages are live regions (WCAG 4.1.3): the list count (updated in place on Load more), the listing restart notice, the save toast, the health warning banner (a polite region present before the warnings arrive), the database unavailable notice, the in-dialog session expired notice and field errors');
}

/* ------------------------------------------------ command palette (Cmd K) */

/** The focused element: its role, accessible-name attributes and data markers. */
const FOCUSED = () => {
  const element = document.activeElement;
  return { role: element?.getAttribute('role') ?? null, trigger: element?.hasAttribute('data-palette-trigger') ?? false, inSidebar: Boolean(element?.closest('aside')), inPalette: Boolean(element?.closest('[data-command-palette]')) };
};
/** The palette's combobox state: the active option (by aria-activedescendant) and the options. */
const COMBOBOX = () => {
  const input = document.querySelector('[data-command-palette] [role="combobox"]');
  const listbox = input && document.getElementById(input.getAttribute('aria-controls'));
  const options = [...document.querySelectorAll('[data-command-palette] [role="option"]')];
  const active = input?.getAttribute('aria-activedescendant');
  return {
    expanded: input?.getAttribute('aria-expanded') ?? null, listboxRole: listbox?.getAttribute('role') ?? null, count: options.length,
    activeIndex: options.findIndex(option => option.id === active), selected: options.filter(option => option.getAttribute('aria-selected') === 'true').map(option => option.id === active),
  };
};

async function commandPaletteCheck(browser) {
  const before = failures.length;
  for (const viewport of Object.keys(VIEWPORTS)) {
    const { context, page, mock, t } = await newContext(browser, { viewport });
    const where = `[${VIEWPORTS[viewport].width} px]`;
    const dialog = page.locator('[data-command-palette]');
    try {
      mock.reset();
      await open(page, '/');
      await page.locator('tr[data-zone-name]').first().waitFor();
      // From the sidebar search (the top bar search on a phone), and back to it on Escape.
      const trigger = page.locator(viewport === 'desktop' ? 'aside [data-palette-trigger]' : 'main [data-palette-trigger]');
      await trigger.focus();
      await page.keyboard.press('Enter');
      await dialog.waitFor();
      let focused = await page.evaluate(FOCUSED);
      if (focused.role !== 'combobox' || !focused.inPalette) fail('palette', `${where} opening from the search control did not put focus on the combobox`);
      await page.keyboard.press('Escape');
      await dialog.waitFor({ state: 'detached' });
      focused = await page.evaluate(FOCUSED);
      if (!focused.trigger) fail('palette', `${where} Escape did not give focus back to the search control that opened the palette`);
      // With the shortcut from a text field; arrows, Home and End move the active option.
      await page.locator('input[type="search"]').focus();
      await page.keyboard.press('ControlOrMeta+K');
      await dialog.waitFor();
      let state = await page.evaluate(COMBOBOX);
      if (state.expanded !== 'true' || state.listboxRole !== 'listbox' || state.count !== 7 || state.activeIndex !== 0) fail('palette', `${where} the shortcut did not open the combobox with the seven pages, the first active: ${JSON.stringify(state)}`);
      await page.keyboard.press('ArrowDown');
      state = await page.evaluate(COMBOBOX);
      if (state.activeIndex !== 1 || state.selected.join() !== 'true') fail('palette', `${where} ArrowDown did not make the second option the only selected one: ${JSON.stringify(state)}`);
      await page.keyboard.press('End');
      if ((await page.evaluate(COMBOBOX)).activeIndex !== 6) fail('palette', `${where} End did not go to the last option`);
      await page.keyboard.press('Home');
      if ((await page.evaluate(COMBOBOX)).activeIndex !== 0) fail('palette', `${where} Home did not go to the first option`);
      // The dialog keeps focus in its one control: Tab cycles back to the combobox.
      await page.keyboard.press('Tab');
      if ((await page.evaluate(FOCUSED)).role !== 'combobox') fail('palette', `${where} Tab left the palette's combobox`);
      // Zones from the server: one request with q and limit 8 once typing pauses; Enter opens the zone.
      await page.keyboard.type('small');
      await dialog.locator('[data-palette-option="zone"]').first().waitFor();
      await page.waitForTimeout(400);
      if (JSON.stringify(mock.zoneSearches) !== JSON.stringify([{ q: 'small', limit: '8' }])) fail('palette', `${where} the zone search requests were ${JSON.stringify(mock.zoneSearches)}, not one request with q=small and limit=8`);
      const status = dialog.locator('[data-palette-status]');
      if (!await status.evaluate(IN_LIVE_REGION) || (await status.textContent()) !== t('paletteResultOne')) fail('palette', `${where} the result count is not announced in a live region`);
      await page.keyboard.press('Enter');
      await dialog.waitFor({ state: 'detached' });
      await heading(page, 'small.example.test.');
      if (new URL(page.url()).pathname !== '/zones/small.example.test.') fail('palette', `${where} Enter did not open the zone page`);
    } catch (error) {
      fail('palette', `${where} ${error.message.split('\n')[0]}`);
    } finally {
      await context.close();
    }
  }
  if (failures.length === before) console.log('PASS UI-006 the command palette opens with Cmd+K or Ctrl+K, also from a text field, and from the sidebar search (the top bar search on a phone); it is a modal combobox whose arrow, Home and End keys move the selected option, whose result count is a live region, which asks the server for zones with q and limit 8 once typing pauses, opens the chosen zone on Enter and gives focus back on Escape, at 1440 and 390 px');
}

/* ------------------------------------------------------- collapsed sidebar */

async function collapsedSidebarCheck(browser) {
  const before = failures.length;
  const desktop = await newContext(browser, { viewport: 'desktop' });
  try {
    const { page, t } = desktop;
    await open(page, '/');
    await page.locator('tr[data-zone-name]').first().waitFor();
    await page.getByRole('button', { name: t('collapseSidebar'), exact: true }).click();
    await page.locator('aside[data-collapsed]').waitFor();
    const check = async when => {
      const width = await page.locator('aside').evaluate(element => element.getBoundingClientRect().width);
      if (Math.round(width) !== 72) fail('sidebar', `${when}: the collapsed sidebar is ${width} px wide, not 72`);
      const navigation = page.getByRole('navigation', { name: t('navigation') });
      for (const label of ['dnsZones', 'importZone', 'forwardZones', 'analytics', 'serverStatus', 'settings']) {
        const link = navigation.getByRole('link', { name: t(label), exact: true });
        if (await link.count() !== 1 || !await link.isVisible()) { fail('sidebar', `${when}: no visible link named "${t(label)}" on the rail`); continue; }
        if (await link.getAttribute('title') !== t(label)) fail('sidebar', `${when}: the link "${t(label)}" has no tooltip`);
        const box = await link.boundingBox();
        if (!box || box.width > 56) fail('sidebar', `${when}: the link "${t(label)}" is not an icon on the rail`);
      }
      for (const name of [t('paletteTrigger'), t('logout'), t('expandSidebar')]) {
        const button = page.locator('aside').getByRole('button', { name, exact: true });
        if (await button.count() !== 1 || !await button.isVisible()) fail('sidebar', `${when}: no visible button named "${name}" on the rail`);
        else if (!(await button.getAttribute('title'))?.includes(name)) fail('sidebar', `${when}: the button "${name}" has no tooltip`);
      }
    };
    await check('after collapsing');
    await page.reload();
    await page.locator('tr[data-zone-name]').first().waitFor();
    if (!await page.locator('aside[data-collapsed]').count()) fail('sidebar', 'the collapsed sidebar was not remembered after a reload');
    else await check('after a reload');
  } catch (error) {
    fail('sidebar', `1440 px: ${error.message.split('\n')[0]}`);
  } finally {
    await desktop.context.close();
  }
  // A phone never gets the rail: with the choice remembered, the toggle is not offered and the drawer shows every label.
  const phone = await newContext(browser, { viewport: 'phone' });
  try {
    const { page, t } = phone;
    await open(page, '/', { sidebar: 'collapsed' });
    await page.locator('tr[data-zone-name]').first().waitFor();
    if (await page.locator('[data-sidebar-toggle]').isVisible()) fail('sidebar', '390 px: the collapse toggle is offered on a phone');
    await page.getByRole('button', { name: t('openMenu') }).click();
    const link = page.getByRole('navigation', { name: t('navigation') }).getByRole('link', { name: t('dnsZones'), exact: true });
    await link.waitFor({ state: 'visible' });
    const labelWidth = await link.locator('[data-nav-label]').evaluate(element => element.getBoundingClientRect().width);
    const drawerWidth = await page.locator('aside').evaluate(element => element.getBoundingClientRect().width);
    if (labelWidth <= 1 || Math.round(drawerWidth) !== 248) fail('sidebar', `390 px: the drawer is ${drawerWidth} px with a label ${labelWidth} px wide, not the full drawer`);
  } catch (error) {
    fail('sidebar', `390 px: ${error.message.split('\n')[0]}`);
  } finally {
    await phone.context.close();
  }
  if (failures.length === before) console.log('PASS UI-006 the collapsed sidebar is a 72 px icon rail whose links and buttons keep their accessible names and have tooltips, it is remembered after a reload, and a phone is never given the rail: no toggle at 390 px and the drawer shows every label');
}

/* ------------------------------------------------------ loading skeletons */

async function skeletonCheck(browser) {
  const before = failures.length;
  const { context, page, mock, t } = await newContext(browser, { viewport: 'desktop' });
  try {
    // The first read fails, and so does its retry: the error must replace the skeleton.
    mock.reset();
    const answer = mock.hold('GET', /^\/zones$/);
    mock.forceOnce('GET', /^\/zones$/, 503, { error: 'database unavailable' });
    await open(page, '/');
    const skeleton = page.locator('[data-table-skeleton]');
    await skeleton.locator('tr[data-skeleton-row]').first().waitFor();
    const shape = await skeleton.evaluate(element => ({
      rows: element.querySelectorAll('tr[data-skeleton-row]').length,
      hidden: element.querySelector('table')?.getAttribute('aria-hidden'),
      busy: Boolean(element.querySelector('[aria-busy="true"]')),
      status: element.querySelector('[role="status"]')?.textContent ?? null,
    }));
    if (shape.rows !== 4 || shape.hidden !== 'true' || !shape.busy || shape.status !== t('loadingZones')) fail('skeleton', `the skeleton is not 4 aria-hidden rows under aria-busy with the loading status: ${JSON.stringify(shape)}`);
    if (!await skeleton.locator('[role="status"]').evaluate(IN_LIVE_REGION)) fail('skeleton', 'the loading status is not a live region');
    answer({ status: 503, body: { error: 'database unavailable' } });
    await skeleton.waitFor({ state: 'detached', timeout: 10_000 });
    await page.locator('[role="alert"]').filter({ hasText: 'database unavailable' }).waitFor();
    // And when it succeeds, the rows replace it.
    mock.reset();
    const release = mock.hold('GET', /^\/zones$/);
    await open(page, '/');
    await skeleton.locator('tr[data-skeleton-row]').first().waitFor();
    release({ status: 200, body: { items: [zoneRecord(1, 'small.example.test.', true)], next_cursor: null } });
    await page.locator('tr[data-zone-name]').first().waitFor();
    if (await skeleton.count()) fail('skeleton', 'the skeleton stayed next to the rows');
  } catch (error) {
    fail('skeleton', error.message.split('\n')[0]);
  } finally {
    await context.close();
  }
  if (failures.length === before) console.log('PASS UI-006 while its first page loads the zones table shows four aria-hidden skeleton rows under aria-busy with a polite loading status, and the rows or, when the read fails, the error notice replace them');
}

/* ----------------------------------------------------------- copy buttons */

async function copyButtonCheck(browser) {
  const before = failures.length;
  const { context, page, t } = await newContext(browser, { viewport: 'desktop' });
  try {
    await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: baseUrl });
    await open(page, '/zones/small.example.test.');
    await page.locator('tr[data-record-id]').first().waitFor();
    const cases = [
      [t('copyWhatZoneName', { name: 'small.example.test.' }), 'small.example.test.'],
      [t('copyWhatRecordName', { name: '_dmarc.small.example.test.' }), '_dmarc.small.example.test.'],
      [t('copyWhatRdata', { name: '_dmarc.small.example.test.', type: 'TXT' }), '"v=DMARC1; p=none" "; rua=mailto:dmarc@example.test"'],
      [t('copyWhatSoaSerial'), '2026110601'],
    ];
    const announcer = page.locator('[data-announcer]');
    if (!await announcer.evaluate(IN_LIVE_REGION) || await announcer.getAttribute('aria-live') !== 'polite') fail('copy', 'the copy announcements are not in a polite live region');
    for (const [what, value] of cases) {
      const button = page.getByRole('button', { name: t('copyLabel', { what }), exact: true });
      if (await button.count() !== 1) { fail('copy', `no button named "${t('copyLabel', { what })}"`); continue; }
      await button.click();
      await page.waitForFunction(text => document.querySelector('[data-announcer]')?.textContent?.trim() === text, t('copiedLabel', { what }), { timeout: 3000 })
        .catch(() => fail('copy', `"${t('copiedLabel', { what })}" was not announced`));
      const copied = await page.evaluate(() => navigator.clipboard.readText());
      if (copied !== value) fail('copy', `"${t('copyLabel', { what })}" copied ${JSON.stringify(copied)}, not ${JSON.stringify(value)}`);
    }
  } catch (error) {
    fail('copy', error.message.split('\n')[0]);
  } finally {
    await context.close();
  }
  if (failures.length === before) console.log('PASS UI-006 the copy buttons put the exact zone name, record name, RDATA and SOA serial on the clipboard and announce it in a polite live region');
}

/* ------------------------------------ 1.4.4, 1.4.11, 1.4.12, 3.3.2/3.3.3 */

async function wcagReflowSpacingAndNonTextContrastCheck(browser) {
  const before = failures.length;
  for (const theme of THEMES) {
    const { context, page, t } = await newContext(browser, { theme, locale: 'en', viewport: 'desktop' });
    try {
      // 1.4.4 Resize text (200%): headings stay visible and document does not overflow horizontally.
      for (const path of ['/', '/zones/small.example.test.', '/settings']) {
        await open(page, path);
        await page.locator('h1').first().waitFor({ state: 'visible' });
        await page.evaluate(() => { document.documentElement.style.fontSize = '200%'; });
        await settle(page);
        const resize = await page.evaluate(() => {
          const h1 = document.querySelector('h1');
          const rect = h1?.getBoundingClientRect();
          return {
            overflow: document.documentElement.scrollWidth - document.documentElement.clientWidth,
            h1Visible: Boolean(rect && rect.width > 0 && rect.height > 0),
          };
        });
        await page.evaluate(() => { document.documentElement.style.fontSize = ''; });
        if (resize.overflow > 2 || !resize.h1Visible) {
          fail('wcag-extra', `1.4.4 resize text 200% [${theme}] ${path}: overflow=${resize.overflow}px h1Visible=${resize.h1Visible}`);
        }
      }

      // 1.4.12 Text spacing override: interactive buttons keep readable box dimensions without overflow.
      await open(page, '/zones/small.example.test.');
      await page.locator('tr[data-record-id]').first().waitFor();
      await page.addStyleTag({
        content: '* { line-height: 1.5 !important; letter-spacing: 0.12em !important; word-spacing: 0.16em !important; } p { margin-bottom: 2em !important; }',
      });
      await settle(page);
      const spacing = await page.evaluate(() => {
        const overflow = document.documentElement.scrollWidth - document.documentElement.clientWidth;
        const brokenButtons = [...document.querySelectorAll('main button')]
          .filter(b => getComputedStyle(b).display !== 'none' && b.offsetParent !== null)
          .filter(b => {
            const r = b.getBoundingClientRect();
            return r.width <= 0 || r.height <= 0;
          }).length;
        return { overflow, brokenButtons };
      });
      if (spacing.overflow > 2 || spacing.brokenButtons > 0) {
        fail('wcag-extra', `1.4.12 text spacing [${theme}]: overflow=${spacing.overflow}px brokenButtons=${spacing.brokenButtons}`);
      }

      // 1.4.11 Non-text contrast (>= 3:1) for focus indicator and form input border.
      await open(page, '/zones/small.example.test.');
      await page.locator('tr[data-record-id]').first().waitFor();
      await page.getByRole('button', { name: t('newRecord') }).click();
      const dialog = page.getByRole('dialog');
      await dialog.waitFor({ state: 'visible' });
      const nameInput = dialog.locator('input').first();
      await nameInput.focus();
      await page.keyboard.press('Tab');
      await page.keyboard.press('Shift+Tab');
      const nonText = await page.evaluate(() => {
        const canvas = document.createElement('canvas');
        canvas.width = 1;
        canvas.height = 1;
        const ctx = canvas.getContext('2d', { willReadFrequently: true });
        const parse = value => {
          ctx.clearRect(0, 0, 1, 1);
          ctx.fillStyle = 'rgba(0, 0, 0, 0)';
          ctx.fillStyle = value;
          ctx.fillRect(0, 0, 1, 1);
          const [r, g, b, a] = ctx.getImageData(0, 0, 1, 1).data;
          return { r, g, b, a: a / 255 };
        };
        const over = (top, bottom) => ({
          r: top.r * top.a + bottom.r * (1 - top.a),
          g: top.g * top.a + bottom.g * (1 - top.a),
          b: top.b * top.a + bottom.b * (1 - top.a),
          a: 1,
        });
        const lum = c => [c.r, c.g, c.b].map(v => v / 255).map(v => v <= 0.04045 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4).reduce((s, v, i) => s + v * [0.2126, 0.7152, 0.0722][i], 0);
        const ratio = (a, b) => (Math.max(lum(a), lum(b)) + 0.05) / (Math.min(lum(a), lum(b)) + 0.05);
        const bgOf = el => {
          const layers = [];
          for (let n = el; n; n = n.parentElement) {
            const c = parse(getComputedStyle(n).backgroundColor);
            if (c.a > 0) { layers.push(c); if (c.a >= 1) break; }
          }
          let bg = layers.pop() ?? { r: 255, g: 255, b: 255, a: 1 };
          while (layers.length) bg = over(layers.pop(), bg);
          return bg;
        };
        const active = document.activeElement;
        if (!active) return { focusRatio: 0, labelledInputs: false };
        const style = getComputedStyle(active);
        const bg = bgOf(active.parentElement ?? active);
        const ringColor = style.outlineStyle !== 'none' && parseFloat(style.outlineWidth) > 0
          ? parse(style.outlineColor)
          : parse(style.borderTopColor);
        const focusRatio = ratio(over(ringColor, bg), bg);
        const inputs = [...document.querySelectorAll('[role="dialog"] input:not([type="hidden"]):not([type="radio"])')];
        const labelledInputs = inputs.length > 0 && inputs.every(inp =>
          Boolean(inp.closest('label') || (inp.id && document.querySelector(`label[for="${inp.id}"]`)) || inp.getAttribute('aria-label') || inp.getAttribute('aria-labelledby')),
        );
        return { focusRatio, labelledInputs };
      });
      if (nonText.focusRatio < 3.0) {
        fail('wcag-extra', `1.4.11 focus indicator contrast [${theme}]: ${nonText.focusRatio.toFixed(2)}:1 < 3.0:1`);
      }
      if (!nonText.labelledInputs) {
        fail('wcag-extra', `3.3.2 form inputs in new-record dialog missing programmatic labels [${theme}]`);
      }

      // 3.3.3 Error suggestion: invalid RDATA submit renders accessible descriptive guidance bound via aria-describedby.
      await dialog.locator('#record-rdata-address').fill('not-an-address');
      await dialog.getByRole('button', { name: t('saveRecord') }).click();
      await dialog.locator('#record-rdata-error').waitFor({ state: 'visible', timeout: 3000 });
      const errorBound = await dialog.locator('#record-rdata-address').evaluate(el => {
        const invalid = el.getAttribute('aria-invalid') === 'true';
        const described = (el.getAttribute('aria-describedby') ?? '').includes('record-rdata-error');
        const msg = document.getElementById('record-rdata-error')?.textContent?.trim() ?? '';
        return { invalid, described, hasText: msg.length > 5 };
      });
      if (!errorBound.invalid || !errorBound.described || !errorBound.hasText) {
        fail('wcag-extra', `3.3.3 error suggestion binding [${theme}]: ${JSON.stringify(errorBound)}`);
      }
    } catch (error) {
      fail('wcag-extra', `[${theme}] ${error.message.split('\n')[0]}`);
    } finally {
      await context.close();
    }
  }
  if (failures.length === before) {
    console.log('PASS UI-006 WCAG 2.2 AA 1.4.4 resize text (200%), 1.4.11 non-text focus contrast (>= 3:1), 1.4.12 text spacing, and 3.3.2/3.3.3 labels and error suggestions verified in light and dark themes');
  }
}

/* ------------------------------------------------------------------ run */

const browser = await chromium.launch({ headless: true });
const started = Date.now();
try {
  const checks = { axe: axeAudit, 'skip-link': skipLinkCheck, focus: focusAndTrapChecks, keyboard: keyboardFlows, motion: reducedMotionCheck, 'target-size': targetSizeCheck, live: liveRegionCheck, palette: commandPaletteCheck, sidebar: collapsedSidebarCheck, skeleton: skeletonCheck, copy: copyButtonCheck, 'wcag-extra': wcagReflowSpacingAndNonTextContrastCheck };
  for (const [name, check] of Object.entries(checks)) if (!ONLY || ONLY.has(name)) await check(browser);
} finally {
  await browser.close();
}
console.log(`a11y audit finished in ${Math.round((Date.now() - started) / 1000)} s with ${failures.length} failure(s)`);
if (failures.length > 0) process.exit(1);
