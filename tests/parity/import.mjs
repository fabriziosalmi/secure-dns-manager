import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const apiUrl = process.env.RDNS_PARITY_API_URL;
const envFile = process.env.RDNS_PARITY_ENV_FILE;
const cliPath = process.env.RDNS_PARITY_CLI;
const mcpPath = process.env.RDNS_PARITY_MCP;
assert.ok(apiUrl && envFile && cliPath && mcpPath, 'run tests/parity/run.sh to provide the isolated API and adapters');
const envValues = Object.fromEntries(readFileSync(envFile, 'utf8').trim().split('\n').map(line => {
  const separator = line.indexOf('=');
  return [line.slice(0, separator), line.slice(separator + 1)];
}));
const token = envValues.RDNS_PARITY_API_TOKEN;
assert.ok(token, 'isolated API token is missing');
const suffix = Math.random().toString(16).slice(2, 10);
const zone = `import-${suffix}.test.`;
const zonePath = `/api/v1/zones/${encodeURIComponent(zone.slice(0, -1))}`;
const tempDir = mkdtempSync(join(tmpdir(), 'rdns-import-parity-'));
const file = join(tempDir, 'zone.json');
const document = {
  format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-03T12:00:00.000000Z',
  zone: { name: zone, active: false, soa: { mname: `ns1.${zone}`, rname: `hostmaster.${zone}`, serial: 20, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 } },
  records: [
    { name: zone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: `ns1.${zone}`, active: true },
    { name: `www.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.20', active: true },
  ],
};
writeFileSync(file, JSON.stringify(document));

async function request(path, { method = 'GET', body, headers = {}, expected = 200 } = {}) {
  const response = await fetch(`${apiUrl}${path}`, {
    method, headers: { Accept: 'application/json', Authorization: `Bearer ${token}`, ...(body === undefined ? {} : { 'Content-Type': 'application/json' }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body), signal: AbortSignal.timeout(3000),
  });
  const text = await response.text();
  assert.equal(response.status, expected, `${method} ${path}: HTTP ${response.status} ${text}`);
  return { data: text ? JSON.parse(text) : undefined, etag: response.headers.get('etag') };
}

function run(program, args, env = process.env) {
  const result = spawnSync(program, args, { encoding: 'utf8', env, timeout: 10000, maxBuffer: 4 * 1024 * 1024 });
  assert.equal(result.status, 0, `${program} ${args.join(' ')} failed: ${result.stderr || result.stdout}`);
  return result.stdout.trim();
}

function mcpCall(name, arguments_) {
  const input = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name, arguments: arguments_ } }),
  ].join('\n') + '\n';
  const result = spawnSync('python3', [mcpPath], {
    encoding: 'utf8', input, timeout: 10000, maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, RDNS_API_URL: apiUrl, RDNS_API_TOKEN: token },
  });
  assert.equal(result.status, 0, `MCP ${name} failed: ${result.stderr}`);
  const replies = result.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(replies.length, 2);
  assert.equal(replies[1].result.isError, false, `MCP ${name}: ${replies[1].result.content[0]?.text}`);
  return JSON.parse(replies[1].result.content[0].text);
}

try {
  // A BIND zone file converts to the same document on every surface.
  const zoneFile = join(tempDir, 'db.bind');
  const zoneText = '$TTL 1h\n@ IN SOA ns1 hostmaster 7 1h 15m 1w 5m\n@ NS ns1\nns1 300 A 192.0.2.1\n';
  writeFileSync(zoneFile, zoneText);
  const convertedBy = [
    (await request('/api/v1/imports/convert', { method: 'POST', body: { zone, zone_file: zoneText } })).data,
    JSON.parse(run(cliPath, ['--url', apiUrl, 'zones', 'import', 'convert', zoneFile, '--zone', zone], { ...process.env, RDNS_API_TOKEN: token })),
    mcpCall('dns_convert_zone_file', { zone, zone_file: zoneText }),
  ].map(({ exported_at, ...rest }) => { assert.ok(exported_at); return rest; });
  assert.equal(convertedBy[0].records.length, 2);
  assert.deepEqual(convertedBy[1], convertedBy[0], 'CLI conversion differs from REST');
  assert.deepEqual(convertedBy[2], convertedBy[0], 'MCP conversion differs from REST');
  await request(zonePath, { expected: 404 });

  const restPreview = await request('/api/v1/imports/validate?mode=create', { method: 'POST', body: document });
  const cliPreview = JSON.parse(run(cliPath, ['--url', apiUrl, 'zones', 'import', 'validate', file, '--mode', 'create'], { ...process.env, RDNS_API_TOKEN: token }));
  const mcpPreview = mcpCall('dns_validate_import', { document, mode: 'create' });
  assert.equal(restPreview.data.plan_hash, cliPreview.plan_hash);
  assert.equal(restPreview.data.plan_hash, mcpPreview.plan_hash);
  assert.match(restPreview.data.preview_id, /^prev_[0-9a-f]{32}$/);
  assert.match(cliPreview.preview_id, /^prev_[0-9a-f]{32}$/);
  assert.match(mcpPreview.preview_id, /^prev_[0-9a-f]{32}$/);
  assert.equal(restPreview.data.creates, 2);
  assert.equal(restPreview.data.deletes, 0);
  await request(zonePath, { expected: 404 });

  // API-003: missing X-Import-Preview-Id must fail 428 before creation.
  await request('/api/v1/imports?mode=create', {
    method: 'POST', body: document, expected: 428,
    headers: { 'If-None-Match': '*', 'X-Import-Plan': restPreview.data.plan_hash },
  });

  // MGMT-013/014 create guard: a create without If-None-Match: * is refused
  // with 428 before the preview is consumed, and creates nothing.
  const unguarded = await request('/api/v1/imports?mode=create', {
    method: 'POST', body: document, expected: 428,
    headers: { 'X-Import-Plan': restPreview.data.plan_hash, 'X-Import-Preview-Id': restPreview.data.preview_id },
  });
  assert.equal(unguarded.data.code, 'precondition_required');
  assert.equal(unguarded.data.params?.header, 'If-None-Match');
  await request(zonePath, { expected: 404 });

  const created = await request('/api/v1/imports?mode=create', {
    method: 'POST', body: document, expected: 201,
    headers: {
      'If-None-Match': '*',
      'X-Import-Plan': restPreview.data.plan_hash,
      'X-Import-Preview-Id': restPreview.data.preview_id,
    },
  });
  assert.equal(created.data.changed, true);
  assert.equal(created.data.effective_serial, 20);

  // MGMT-013/014 create guard: create mode never overwrites an existing zone.
  const recreated = await request('/api/v1/imports?mode=create', {
    method: 'POST', body: document, expected: 409,
    headers: {
      'If-None-Match': '*',
      'X-Import-Plan': restPreview.data.plan_hash,
      'X-Import-Preview-Id': restPreview.data.preview_id,
    },
  });
  assert.equal(recreated.data.code, 'zone_exists');
  const live = await request(zonePath);
  const etagBeforeNoop = live.etag;
  const noopPreview = await request('/api/v1/imports/validate?mode=replace', { method: 'POST', body: document });
  assert.equal(noopPreview.data.base_etag, etagBeforeNoop);
  assert.equal(noopPreview.data.creates + noopPreview.data.updates + noopPreview.data.deletes, 0);
  const noop = mcpCall('dns_start_import', {
    document,
    mode: 'replace',
    plan_hash: noopPreview.data.plan_hash,
    preview_id: noopPreview.data.preview_id,
    if_match: etagBeforeNoop,
  });
  assert.equal(noop.changed, false);
  assert.equal((await request(zonePath)).etag, etagBeforeNoop, 'a semantic no-op must preserve the management revision');

  // API-003 single-use break-test: reusing the consumed preview_id fails 412 import_preview_reused even when ETag is unchanged.
  const reusedNoop = await request('/api/v1/imports?mode=replace', {
    method: 'POST', body: document, expected: 412,
    headers: {
      'If-Match': etagBeforeNoop,
      'X-Import-Plan': noopPreview.data.plan_hash,
      'X-Import-Preview-Id': noopPreview.data.preview_id,
    },
  });
  assert.equal(reusedNoop.data.code, 'import_preview_reused');

  const changedDocument = structuredClone(document);
  changedDocument.records[1].rdata = '198.51.100.20';
  writeFileSync(file, JSON.stringify(changedDocument));
  const reviewed = await request('/api/v1/imports/validate?mode=replace', { method: 'POST', body: changedDocument });
  assert.equal(reviewed.data.creates, 1);
  assert.equal(reviewed.data.updates, 0);
  assert.equal(reviewed.data.deletes, 1);
  const applied = JSON.parse(run(cliPath, [
    '--url', apiUrl, 'zones', 'import', 'apply', file, '--mode', 'replace',
    '--plan-hash', reviewed.data.plan_hash,
    '--preview-id', reviewed.data.preview_id,
    '--if-match', reviewed.data.base_etag,
  ], { ...process.env, RDNS_API_TOKEN: token }));
  assert.equal(applied.changed, true);
  assert.equal(applied.creates, 1);
  assert.equal(applied.updates, 0);
  assert.equal(applied.deletes, 1);
  assert.equal(applied.effective_serial, 21);
  const appliedSnapshot = await request(`${zonePath}/export`);
  const aRecords = appliedSnapshot.data.records.filter(record => record.rtype === 'A').map(record => record.rdata);
  assert.deepEqual(aRecords, ['198.51.100.20']);
  assert.ok(appliedSnapshot.data.records.every(record => Number.isInteger(record.rtype_code) && record.rtype_code > 0));
  await request('/api/v1/imports?mode=replace', {
    method: 'POST', body: changedDocument, expected: 412,
    headers: {
      'If-Match': reviewed.data.base_etag,
      'X-Import-Plan': reviewed.data.plan_hash,
      'X-Import-Preview-Id': reviewed.data.preview_id,
    },
  });
  // Every claim of this line is asserted above: no zone exists after the three
  // previews (side-effect-free), equal plan hashes (REST/CLI/MCP parity), 428
  // without If-None-Match and 409 zone_exists on an existing zone (create
  // guard), unchanged ETag after a no-op, the reviewed apply counts, and 412
  // for a stale revision.
  console.log('PASS MGMT-013/014 side-effect-free preview and REST/CLI/MCP parity, create guard, no-op revision stability, reviewed apply and stale revision rejection');

  // RR-002 + RR-012 + IO-004 live cross-surface round-trip: SVCB/HTTPS RFC 9460 Appendix D
  // vectors + generic RFC 3597 TYPE65280 + CAA mixed-case tag across REST, CLI, and MCP.
  const rrZone = `rr-${suffix}.test.`;
  const rrZonePath = `/api/v1/zones/${encodeURIComponent(rrZone.slice(0, -1))}`;
  const rrDoc = {
    format: 'secure-dns-manager.zone-export',
    version: 1,
    exported_at: '2026-12-15T12:00:00.000000Z',
    zone: {
      name: rrZone,
      active: false,
      soa: { mname: `ns1.${rrZone}`, rname: `hostmaster.${rrZone}`, serial: 50, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 },
    },
    records: [
      { name: rrZone, rtype: 'NS', rtype_code: 2, rclass: 'IN', ttl: 300, rdata: `ns1.${rrZone}`, active: true },
      { name: `alias.${rrZone}`, rtype: 'SVCB', rtype_code: 64, rclass: 'IN', ttl: 300, rdata: '0 foo.example.com.', active: true },
      { name: `svc.${rrZone}`, rtype: 'HTTPS', rtype_code: 65, rclass: 'IN', ttl: 300, rdata: '1 . alpn="h2,h3" port=8443 ipv4hint=192.0.2.1 ipv6hint=2001:db8::1 mandatory=alpn,port key65280=hello', active: true },
      { name: `caa.${rrZone}`, rtype: 'CAA', rtype_code: 257, rclass: 'IN', ttl: 300, rdata: '0 issue "letsencrypt.org"', active: true },
      { name: `opaque.${rrZone}`, rtype: 'TYPE65280', rtype_code: 65280, rclass: 'IN', ttl: 300, rdata: '\\# 4 deadbeef', active: true },
    ],
  };
  try {
    const rrPrev = await request('/api/v1/imports/validate?mode=create', { method: 'POST', body: rrDoc });
    await request('/api/v1/imports?mode=create', {
      method: 'POST', body: rrDoc, expected: 201,
      headers: { 'If-None-Match': '*', 'X-Import-Plan': rrPrev.data.plan_hash, 'X-Import-Preview-Id': rrPrev.data.preview_id },
    });
    const rrExportRest = (await request(`${rrZonePath}/export`)).data;
    const rrExportCli = JSON.parse(run(cliPath, ['--url', apiUrl, 'zones', 'export', rrZone], { ...process.env, RDNS_API_TOKEN: token }));
    const rrExportMcp = mcpCall('dns_export_zone', { name: rrZone });
    assert.deepEqual(rrExportCli.records, rrExportRest.records, 'CLI and REST multi-type exports must match');
    assert.deepEqual(rrExportMcp.records, rrExportRest.records, 'MCP and REST multi-type exports must match');
    assert.ok(rrExportRest.records.some(r => r.rtype === 'SVCB' && r.rtype_code === 64));
    assert.ok(rrExportRest.records.some(r => r.rtype === 'HTTPS' && r.rtype_code === 65));
    assert.ok(rrExportRest.records.some(r => r.rtype === 'TYPE65280' && r.rtype_code === 65280));
    // Re-importing exported document as replace must be a zero-diff no-op.
    const rrNoopPrev = await request('/api/v1/imports/validate?mode=replace', { method: 'POST', body: rrExportRest });
    assert.equal(rrNoopPrev.data.creates + rrNoopPrev.data.updates + rrNoopPrev.data.deletes, 0);
    // RFC 9460 Appendix D.3 failure vector (AliasMode with SvcParams) must be rejected.
    const rrZoneLive = await request(rrZonePath);
    await request(`${rrZonePath}/records`, {
      method: 'POST', expected: 400,
      headers: { 'If-Match': rrZoneLive.etag },
      body: { name: `bad.${rrZone}`, rtype: 'SVCB', rclass: 'IN', ttl: 300, rdata: '0 foo.example.com. port=443', active: true },
    });
  } finally {
    try {
      const cur = await request(rrZonePath);
      if (cur.etag) await request(`${rrZonePath}?confirm=${encodeURIComponent(rrZone)}`, { method: 'DELETE', expected: 204, headers: { 'If-Match': cur.etag } });
    } catch { /* ignore cleanup error */ }
  }
  console.log('PASS MGMT-013/014 + API-003 + IO-004 + RR-002/RR-012 preview/apply, single-use preview_id, and multi-type SVCB/HTTPS round-trip');
} finally {
  try {
    const current = await request(zonePath);
    if (current.etag) await request(`${zonePath}?confirm=${encodeURIComponent(zone)}`, { method: 'DELETE', expected: 204, headers: { 'If-Match': current.etag } });
  } catch { /* A failed preview must not leave a disposable zone behind. */ }
  rmSync(tempDir, { recursive: true, force: true });
}
