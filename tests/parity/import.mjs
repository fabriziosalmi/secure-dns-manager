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
  const restPreview = await request('/api/v1/imports/validate?mode=create', { method: 'POST', body: document });
  const cliPreview = JSON.parse(run(cliPath, ['--url', apiUrl, 'zones', 'import', 'validate', file, '--mode', 'create'], { ...process.env, RDNS_API_TOKEN: token }));
  const mcpPreview = mcpCall('dns_validate_import', { document, mode: 'create' });
  assert.equal(restPreview.data.plan_hash, cliPreview.plan_hash);
  assert.equal(restPreview.data.plan_hash, mcpPreview.plan_hash);
  assert.equal(restPreview.data.creates, 2);
  assert.equal(restPreview.data.deletes, 0);
  await request(zonePath, { expected: 404 });

  const created = await request('/api/v1/imports?mode=create', {
    method: 'POST', body: document, expected: 201,
    headers: { 'If-None-Match': '*', 'X-Import-Plan': restPreview.data.plan_hash },
  });
  assert.equal(created.data.changed, true);
  assert.equal(created.data.effective_serial, 20);
  const live = await request(zonePath);
  const etagBeforeNoop = live.etag;
  const noopPreview = await request('/api/v1/imports/validate?mode=replace', { method: 'POST', body: document });
  assert.equal(noopPreview.data.base_etag, etagBeforeNoop);
  assert.equal(noopPreview.data.creates + noopPreview.data.updates + noopPreview.data.deletes, 0);
  const noop = mcpCall('dns_start_import', {
    document, mode: 'replace', plan_hash: noopPreview.data.plan_hash, if_match: etagBeforeNoop,
  });
  assert.equal(noop.changed, false);
  assert.equal((await request(zonePath)).etag, etagBeforeNoop, 'a semantic no-op must preserve the management revision');

  const changedDocument = structuredClone(document);
  changedDocument.records[1].rdata = '198.51.100.20';
  writeFileSync(file, JSON.stringify(changedDocument));
  const reviewed = await request('/api/v1/imports/validate?mode=replace', { method: 'POST', body: changedDocument });
  assert.equal(reviewed.data.creates, 1);
  assert.equal(reviewed.data.updates, 0);
  assert.equal(reviewed.data.deletes, 1);
  const applied = JSON.parse(run(cliPath, [
    '--url', apiUrl, 'zones', 'import', 'apply', file, '--mode', 'replace',
    '--plan-hash', reviewed.data.plan_hash, '--if-match', reviewed.data.base_etag,
  ], { ...process.env, RDNS_API_TOKEN: token }));
  assert.equal(applied.changed, true);
  assert.equal(applied.creates, 1);
  assert.equal(applied.updates, 0);
  assert.equal(applied.deletes, 1);
  assert.equal(applied.effective_serial, 21);
  const appliedSnapshot = await request(`${zonePath}/export`);
  const aRecords = appliedSnapshot.data.records.filter(record => record.rtype === 'A').map(record => record.rdata);
  assert.deepEqual(aRecords, ['198.51.100.20']);
  await request('/api/v1/imports?mode=replace', {
    method: 'POST', body: changedDocument, expected: 412,
    headers: { 'If-Match': reviewed.data.base_etag, 'X-Import-Plan': reviewed.data.plan_hash },
  });
  console.log('PASS MGMT-013/014 side-effect-free preview and REST/CLI/MCP parity, create guard, no-op revision stability, reviewed apply and stale revision rejection');
} finally {
  try {
    const current = await request(zonePath);
    if (current.etag) await request(`${zonePath}?confirm=${encodeURIComponent(zone)}`, { method: 'DELETE', expected: 204, headers: { 'If-Match': current.etag } });
  } catch { /* A failed preview must not leave a disposable zone behind. */ }
  rmSync(tempDir, { recursive: true, force: true });
}
