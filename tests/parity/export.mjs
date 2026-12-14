import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';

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

const zone = `export-${Math.random().toString(16).slice(2, 10)}.test.`;
const zonePath = `/api/v1/zones/${encodeURIComponent(zone.slice(0, -1))}`;
const documentKeys = ['exported_at', 'format', 'records', 'version', 'zone'];

async function request(path, { method = 'GET', body, auth = true, expected = 200, etag } = {}) {
  const headers = { Accept: 'application/json' };
  if (auth) headers.Authorization = `Bearer ${token}`;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (etag) headers['If-Match'] = etag;
  const response = await fetch(`${apiUrl}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(3000),
  });
  const text = await response.text();
  assert.equal(response.status, expected, `${method} ${path}: HTTP ${response.status} ${text}`);
  return {
    response,
    data: text ? JSON.parse(text) : undefined,
    etag: response.headers.get('etag'),
  };
}

function command(program, args, env) {
  const result = spawnSync(program, args, { encoding: 'utf8', env, timeout: 10000, maxBuffer: 4 * 1024 * 1024 });
  assert.equal(result.status, 0, `${program} ${args.join(' ')} failed: ${result.stderr || result.stdout}`);
  return result.stdout.trim();
}

function comparable(document) {
  const { exported_at: _exportedAt, ...stable } = document;
  return stable;
}

let zoneCreated = false;
try {
  await request(`${zonePath}/export`, { auth: false, expected: 401 });
  await request(`/api/v1/zones/missing-export-probe.test/export`, { expected: 404 });

  const created = await request('/api/v1/zones', {
    method: 'POST', expected: 201,
    body: { name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`, soa_serial: 42, active: false },
  });
  zoneCreated = true;
  let etag = created.etag;
  const inputs = [
    { name: `www.${zone}`, rtype: 'A', rdata: '192.0.2.10', active: true },
    { name: `old.${zone}`, rtype: 'A', rdata: '192.0.2.11', active: false },
    { name: zone, rtype: 'NS', rdata: `ns1.${zone}`, active: true },
  ];
  for (const record of inputs) {
    const result = await request(`${zonePath}/records`, {
      method: 'POST', expected: 201, etag,
      body: { ...record, rclass: 'IN', ttl: 300 },
    });
    etag = result.etag;
  }

  const exported = await request(`${zonePath}/export`);
  assert.match(exported.response.headers.get('content-type') || '', /^application\/json\s*;/i);
  assert.equal(exported.etag, etag);
  assert.deepEqual(Object.keys(exported.data).sort(), documentKeys);
  assert.equal(exported.data.format, 'secure-dns-manager.zone-export');
  assert.equal(exported.data.version, 1);
  assert.ok(Number.isFinite(Date.parse(exported.data.exported_at)), 'exported_at must be an ISO date-time');
  assert.deepEqual(exported.data.zone, {
    name: zone,
    active: false,
    soa: {
      mname: `ns1.${zone}`, rname: `hostmaster.${zone}`, serial: 45,
      refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600,
    },
  });
  assert.deepEqual(exported.data.records.map(({ name, rtype, rclass, ttl, rdata, active }) => ({
    name, rtype, rclass, ttl, rdata, active,
  })), [
    { name: zone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: `ns1.${zone}`, active: true },
    { name: `old.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.11', active: false },
    { name: `www.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true },
  ]);
  assert.ok(exported.data.records.every(record => !('id' in record) && !('zone_id' in record)));
  assert.ok(!('id' in exported.data.zone) && !('revision' in exported.data.zone) && !('etag' in exported.data.zone));

  const repeated = await request(`${zonePath}/export`);
  assert.deepEqual(comparable(repeated.data), comparable(exported.data), 'export ordering/content must be stable within one revision');
  assert.equal(repeated.etag, exported.etag);

  const cliDocument = JSON.parse(command(cliPath, ['--url', apiUrl, 'zones', 'export', zone], {
    ...process.env, RDNS_API_TOKEN: token,
  }));
  assert.deepEqual(comparable(cliDocument), comparable(exported.data), 'CLI must return the same export contract');

  const mcpInput = [
    JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { protocolVersion: '2025-11-25' } }),
    JSON.stringify({ jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'dns_export_zone', arguments: { name: zone } } }),
  ].join('\n') + '\n';
  const mcpResult = spawnSync('python3', [mcpPath], {
    encoding: 'utf8', input: mcpInput, timeout: 10000, maxBuffer: 4 * 1024 * 1024,
    env: { ...process.env, RDNS_API_URL: apiUrl, RDNS_API_TOKEN: token },
  });
  assert.equal(mcpResult.status, 0, `MCP export failed: ${mcpResult.stderr}`);
  const mcpResponses = mcpResult.stdout.trim().split('\n').map(line => JSON.parse(line));
  assert.equal(mcpResponses.length, 2);
  assert.equal(mcpResponses[1].result.isError, false);
  const mcpDocument = JSON.parse(mcpResponses[1].result.content[0].text);
  assert.deepEqual(comparable(mcpDocument), comparable(exported.data), 'MCP must return the same export contract without adding ETag fields');

  console.log('PASS MGMT-016 authenticated export, 404, stable snapshot schema, inactive records, deterministic ordering, REST/CLI/MCP parity');
} finally {
  if (zoneCreated) {
    const current = await request(zonePath).catch(() => null);
    if (current?.etag) await request(`${zonePath}?confirm=${encodeURIComponent(zone)}`, { method: 'DELETE', expected: 204, etag: current.etag });
  }
}
