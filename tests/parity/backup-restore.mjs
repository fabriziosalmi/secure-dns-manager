import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createSocket } from 'node:dgram';
import { createServer } from 'node:net';

const apiUrl = process.env.RDNS_PARITY_API_URL;
const envFile = process.env.RDNS_PARITY_ENV_FILE;
const composeFile = process.env.RDNS_PARITY_COMPOSE_FILE;
const project = process.env.RDNS_PARITY_PROJECT;
let activeApiPort = Number(process.env.RDNS_PARITY_RESTORE_API_PORT);
let activeDnsPort = Number(process.env.RDNS_PARITY_RESTORE_DNS_PORT);
assert.ok(apiUrl && envFile && composeFile && project && activeApiPort && activeDnsPort, 'run tests/parity/run.sh to provide an isolated stack');

const envSecrets = Object.fromEntries((await import('node:fs')).readFileSync(envFile, 'utf8')
  .trim().split('\n').map(line => line.split(/=(.*)/s).slice(0, 2)));
const token = envSecrets.RDNS_PARITY_API_TOKEN;
const dbPassword = envSecrets.RDNS_PARITY_DB_PASSWORD;
const appPassword = envSecrets.RDNS_PARITY_APP_PASSWORD;
const migratePassword = envSecrets.RDNS_PARITY_MIGRATE_PASSWORD;
assert.ok(token && dbPassword && appPassword && migratePassword, 'isolated credentials are missing');
const zone = `backup-${Math.random().toString(16).slice(2, 10)}.test.`;
const owner = `restore-check.${zone}`;
const address = '192.0.2.241';
const childZone = `child.${zone}`;
const zonePath = `/api/v1/zones/${encodeURIComponent(zone.slice(0, -1))}`;
const tempDir = mkdtempSync(join(tmpdir(), 'rdns-backup-restore.'));
const dumpPath = join(tempDir, 'rdns.dump');
const hashPath = join(tempDir, 'rdns.dump.sha256');
const dbName = `${project}-postgres-1`;
const restoreDbName = `${project}-restore-postgres`;
const restoreAppName = `${project}-restore-app`;
const network = `${project}_default`;
const configPath = fileURLToPath(new URL('../../deploy/rdns.toml', import.meta.url));

function command(program, args, { env = process.env, expected = 0, timeout = 30000, maxBuffer = 8 * 1024 * 1024 } = {}) {
  const result = spawnSync(program, args, { encoding: 'utf8', env, timeout, maxBuffer });
  assert.equal(result.status, expected,
    `${program} ${args.join(' ')} exited ${result.status}: ${result.stderr || result.stdout}`);
  return result.stdout.trim();
}

function compose(args, options) {
  return command('docker', ['compose', '--project-name', project, '--env-file', envFile,
    '-f', composeFile, ...args], options);
}

function docker(args, options) {
  return command('docker', args, options);
}

function pickFreeTcpPort(avoid = new Set()) {
  return new Promise((resolve, reject) => {
    let attempts = 0;
    const tryBind = () => {
      attempts += 1;
      const server = createServer();
      server.unref();
      server.once('error', error => {
        server.close(() => {
          if (attempts < 32) tryBind();
          else reject(error);
        });
      });
      server.listen(0, '127.0.0.1', () => {
        const address = server.address();
        const port = typeof address === 'object' && address ? address.port : 0;
        server.close(() => {
          if (!port || avoid.has(port)) {
            if (attempts < 32) tryBind();
            else reject(new Error('could not allocate a free loopback TCP port'));
          } else {
            resolve(port);
          }
        });
      });
    };
    tryBind();
  });
}

function pickFreeUdpTcpPort(avoid = new Set()) {
  return new Promise((resolve, reject) => {
    let attempts = 0;
    const tryBind = () => {
      attempts += 1;
      const server = createServer();
      server.unref();
      server.once('error', error => {
        server.close(() => {
          if (attempts < 64) tryBind();
          else reject(error);
        });
      });
      server.listen(0, '127.0.0.1', () => {
        const address = server.address();
        const port = typeof address === 'object' && address ? address.port : 0;
        if (!port || avoid.has(port)) {
          server.close(() => {
            if (attempts < 64) tryBind();
            else reject(new Error('could not allocate a free loopback UDP+TCP port'));
          });
          return;
        }
        const udp = createSocket('udp4');
        udp.once('error', () => {
          try { udp.close(); } catch { /* ignore */ }
          server.close(() => {
            if (attempts < 64) tryBind();
            else reject(new Error('could not allocate a free loopback UDP+TCP port'));
          });
        });
        udp.bind(port, '127.0.0.1', () => {
          udp.close(() => {
            server.close(() => resolve(port));
          });
        });
      });
    };
    tryBind();
  });
}

async function request(base, method, path, body, { etag, expected = 200 } = {}) {
  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (etag) headers['If-Match'] = etag;
  const response = await fetch(`${base}${path}`, {
    method,
    headers,
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(3000),
  });
  const text = await response.text();
  assert.equal(response.status, expected, `${method} ${path}: ${response.status} ${text}`);
  return { data: text ? JSON.parse(text) : undefined, etag: response.headers.get('etag') };
}

function skipName(packet, offset) {
  while (offset < packet.length) {
    const length = packet[offset];
    if ((length & 0xc0) === 0xc0) return offset + 2;
    offset += 1;
    if (length === 0) return offset;
    offset += length;
  }
  throw new Error('truncated DNS name in restored response');
}

function dnsQuery(name, qtype = 1) {
  const socket = createSocket('udp4');
  const id = Math.floor(Math.random() * 0x10000);
  const labels = name.replace(/\.$/, '').split('.').map(label => {
    const bytes = Buffer.from(label);
    return Buffer.concat([Buffer.from([bytes.length]), bytes]);
  });
  const question = Buffer.concat([...labels, Buffer.from([0, qtype >> 8, qtype & 0xff, 0, 1])]);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const packet = Buffer.concat([header, question]);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error('restored DNS listener timed out')), 1500);
    const finish = (error, response) => {
      clearTimeout(timer);
      socket.close();
      if (error) reject(error);
      else resolve(response);
    };
    socket.once('error', error => finish(error));
    socket.once('message', response => {
      try {
        assert.equal(response.readUInt16BE(0), id, 'restored DNS response ID mismatch');
        const flags = response.readUInt16BE(2);
        if (!(flags & 0x0400)) {
          const logs = spawnSync('docker', ['logs', restoreAppName], {
            encoding: 'utf8', timeout: 3000, maxBuffer: 1024 * 1024,
          });
          const safeLogs = `${logs.stdout || ''}${logs.stderr || ''}`
            .replaceAll(token, '[redacted-token]')
            .replaceAll(dbPassword, '[redacted-db-password]')
            .replaceAll(encodeURIComponent(dbPassword), '[redacted-db-password]')
            .split('\n').slice(-40).join('\n');
          console.error(`Restored app logs before non-authoritative DNS response:\n${safeLogs}`);
        }
        assert.ok(flags & 0x0400,
          `restored DNS response for ${name} TYPE ${qtype} is not authoritative: flags=0x${flags.toString(16)}, rcode=${flags & 0x000f}`);
        let cursor = 12;
        const qdCount = response.readUInt16BE(4);
        const anCount = response.readUInt16BE(6);
        for (let index = 0; index < qdCount; index += 1) cursor = skipName(response, cursor) + 4;
        const answers = [];
        for (let index = 0; index < anCount; index += 1) {
          cursor = skipName(response, cursor);
          const type = response.readUInt16BE(cursor);
          const klass = response.readUInt16BE(cursor + 2);
          const length = response.readUInt16BE(cursor + 8);
          const dataStart = cursor + 10;
          answers.push({ type, klass, data: response.subarray(dataStart, dataStart + length) });
          cursor = dataStart + length;
        }
        finish(null, answers);
      } catch (error) {
        finish(error);
      }
    });
    socket.send(packet, activeDnsPort, '127.0.0.1', error => { if (error) finish(error); });
  });
}

function wireName(name) {
  const labels = name.replace(/\.$/, '').split('.').map(label => {
    const bytes = Buffer.from(label);
    return Buffer.concat([Buffer.from([bytes.length]), bytes]);
  });
  return Buffer.concat([...labels, Buffer.from([0])]);
}

function dnssecWireFixtures(algorithm) {
  const dnskey = Buffer.from([1, 1, 3, algorithm, 1, 2, 3]);
  const ds = Buffer.from([
    0x30, 0x39, algorithm, 2,
    ...Buffer.from('000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f', 'hex'),
  ]);
  const rrsigHeader = Buffer.alloc(18);
  rrsigHeader.writeUInt16BE(48, 0);
  rrsigHeader[2] = algorithm;
  rrsigHeader[3] = 2;
  rrsigHeader.writeUInt32BE(300, 4);
  rrsigHeader.writeUInt32BE(Date.parse('2027-10-28T00:00:00Z') / 1000, 8);
  rrsigHeader.writeUInt32BE(Date.parse('2026-10-28T00:00:00Z') / 1000, 12);
  rrsigHeader.writeUInt16BE(12345, 16);
  const rrsig = Buffer.concat([rrsigHeader, wireName(zone), Buffer.from([1, 2, 3])]);
  return { dnskey, ds, rrsig };
}

try {
  let zoneResult = await request(apiUrl, 'POST', '/api/v1/zones', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`, active: false,
  }, { expected: 201 });
  let currentEtag = zoneResult.etag;
  const ns = await request(apiUrl, 'POST', `${zonePath}/records`, {
    name: zone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: `ns1.${zone}`, active: true,
  }, { etag: currentEtag, expected: 201 });
  currentEtag = (await request(apiUrl, 'GET', zonePath)).etag;
  const record = await request(apiUrl, 'POST', `${zonePath}/records`, {
    name: owner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: address, active: true,
  }, { etag: currentEtag, expected: 201 });
  const dnssecAlgorithms = [5, 7, 8, 10, 13, 14, 15, 16];
  const dnssecRecords = [
    { name: childZone, rtype: 'NS', rdata: `ns.${childZone}` },
    ...dnssecAlgorithms.flatMap(algorithm => [
      { name: zone, rtype: 'DNSKEY', rdata: `257 3 ${algorithm} AQID` },
      { name: childZone, rtype: 'DS', rdata: `12345 ${algorithm} 2 000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f` },
      { name: zone, rtype: 'RRSIG', rdata: `DNSKEY ${algorithm} 2 300 20271028000000 20261028000000 12345 ${zone} AQID` },
    ]),
  ];
  for (const dnssecRecord of dnssecRecords) {
    currentEtag = (await request(apiUrl, 'GET', zonePath)).etag;
    await request(apiUrl, 'POST', `${zonePath}/records`, {
      ...dnssecRecord, rclass: 'IN', ttl: 300, active: true,
    }, { etag: currentEtag, expected: 201 });
  }
  currentEtag = (await request(apiUrl, 'GET', zonePath)).etag;
  zoneResult = await request(apiUrl, 'PATCH', zonePath, { active: true }, { etag: currentEtag });
  assert.equal(zoneResult.data.active, true);

  compose(['exec', '-T', 'postgres', 'pg_dump', '-U', 'rdns', '--format=custom', '--no-owner', '--no-acl',
    '-f', '/tmp/rdns-parity.dump', 'rdns'], { timeout: 30000 });
  compose(['exec', '-T', 'postgres', 'sh', '-c',
    'cd /tmp && sha256sum rdns-parity.dump > rdns-parity.dump.sha256'], { timeout: 10000 });
  compose(['exec', '-T', 'postgres', 'pg_restore', '--list', '/tmp/rdns-parity.dump'], { timeout: 10000 });
  const sqlDump = compose(['exec', '-T', 'postgres', 'pg_restore', '--no-owner', '--no-acl',
    '--file=-', '/tmp/rdns-parity.dump'], { timeout: 30000, maxBuffer: 32 * 1024 * 1024 });
  assert.equal(sqlDump.includes(token), false, 'API token leaked into the PostgreSQL backup');
  assert.equal(sqlDump.includes(dbPassword), false, 'database credential leaked into the PostgreSQL backup');

  const sourceDump = `${dbName}:/tmp/rdns-parity.dump`;
  const sourceHash = `${dbName}:/tmp/rdns-parity.dump.sha256`;
  docker(['cp', sourceDump, dumpPath]);
  docker(['cp', sourceHash, hashPath]);
  docker(['run', '-d', '--name', restoreDbName, '--network', network,
    '-e', 'POSTGRES_DB=rdns_restore', '-e', 'POSTGRES_USER=rdns', '-e', 'POSTGRES_PASSWORD', 'postgres:17-alpine'], {
    env: { ...process.env, POSTGRES_PASSWORD: dbPassword },
  });
  let ready = false;
  for (let attempt = 0; attempt < 40; attempt += 1) {
    // The official image briefly starts a socket-only bootstrap server, then
    // shuts it down before starting the persistent TCP listener. Probe TCP so
    // the bootstrap server cannot be mistaken for the restored instance.
    const probe = spawnSync('docker', ['exec', restoreDbName, 'pg_isready', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_restore'], {
      encoding: 'utf8', timeout: 1000,
    });
    if (probe.status === 0) { ready = true; break; }
    await new Promise(resolve => setTimeout(resolve, 250));
  }
  assert.ok(ready, 'empty PostgreSQL restore container did not become ready');
  docker(['cp', dumpPath, `${restoreDbName}:/tmp/rdns-parity.dump`]);
  docker(['cp', hashPath, `${restoreDbName}:/tmp/rdns-parity.dump.sha256`]);
  docker(['exec', '-w', '/tmp', restoreDbName, 'sha256sum', '-c', 'rdns-parity.dump.sha256']);
  docker(['exec', restoreDbName, 'pg_restore', '-h', '127.0.0.1', '--exit-on-error', '--no-owner', '--no-acl',
    '-U', 'rdns', '-d', 'rdns_restore', '/tmp/rdns-parity.dump'], { timeout: 30000 });
  const restoredSql = docker(['exec', restoreDbName, 'psql', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_restore',
    '-v', 'ON_ERROR_STOP=1', '-t', '-A', '-F', '|', '-c',
    `SELECT r.name,r.rtype,r.rdata,r.ttl,r.active FROM zones z JOIN records r ON r.zone_id=z.id WHERE z.name='${zone}' AND r.name IN ('${owner}','${zone}','${childZone}') ORDER BY r.name,r.rtype`]);
  const expectedRestoredRows = [
    `${owner}|A|${address}|300|t`,
    `${zone}|NS|ns1.${zone}|300|t`,
    ...dnssecRecords.map(item => `${item.name}|${item.rtype}|${item.rdata}|300|t`),
  ].sort();
  assert.deepEqual(restoredSql.split('\n').sort(), expectedRestoredRows,
    'restored A and DNSSEC record rows differ from the committed source');

  const dbInitSqlPath = fileURLToPath(new URL('../../deploy/db-init.sql', import.meta.url));
  docker(['cp', dbInitSqlPath, `${restoreDbName}:/tmp/db-init.sql`]);
  docker(['exec', '-e', `RDNS_APP_PASSWORD=${appPassword}`, '-e', `RDNS_MIGRATE_PASSWORD=${migratePassword}`,
    restoreDbName, 'psql', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_restore', '-v', 'ON_ERROR_STOP=1', '-f', '/tmp/db-init.sql']);

  const restoredDbUrl = `postgres://rdns_app:${encodeURIComponent(appPassword)}@${restoreDbName}:5432/rdns_restore`;
  const appImage = compose(['images', '-q', 'rdns']);
  assert.match(appImage, /^(?:sha256:)?[0-9a-f]{64}$/i, 'could not resolve the tested rDNS image');
  // Allocate fresh loopback ports right before starting the restored container
  // (earlier steps in run.sh take several minutes, during which ephemeral ports
  // chosen at startup can be reused by other host sockets) and retry on bind races.
  let startedRestoredApp = false;
  let lastStartError = '';
  for (let attempt = 0; attempt < 5; attempt += 1) {
    activeApiPort = await pickFreeTcpPort();
    activeDnsPort = await pickFreeUdpTcpPort(new Set([activeApiPort]));
    const startResult = spawnSync('docker', ['run', '-d', '--name', restoreAppName, '--network', network, '--cap-add', 'NET_BIND_SERVICE',
      '-v', `${configPath}:/etc/rdns/rdns.toml:ro`,
      '-p', `127.0.0.1:${activeApiPort}:8080`, '-p', `127.0.0.1:${activeDnsPort}:53/udp`, '-p', `127.0.0.1:${activeDnsPort}:53/tcp`,
      '-e', 'RDNS_DATABASE_URL', '-e', 'RDNS_API_TOKEN', appImage], {
      encoding: 'utf8',
      timeout: 30000,
      maxBuffer: 8 * 1024 * 1024,
      env: { ...process.env, RDNS_DATABASE_URL: restoredDbUrl, RDNS_API_TOKEN: token },
    });
    if (startResult.status === 0) {
      startedRestoredApp = true;
      break;
    }
    lastStartError = `${startResult.stderr || startResult.stdout || ''}`.trim();
    spawnSync('docker', ['rm', '-f', restoreAppName], { encoding: 'utf8', timeout: 10000 });
    if (!/address already in use|port is already allocated/i.test(lastStartError)) {
      break;
    }
  }
  assert.ok(startedRestoredApp, `docker run ${restoreAppName} failed: ${lastStartError}`);
  const restoredBase = `http://127.0.0.1:${activeApiPort}`;
  let healthy = false;
  for (let attempt = 0; attempt < 50; attempt += 1) {
    try {
      const response = await fetch(`${restoredBase}/api/v1/health`, {
        headers: { Authorization: `Bearer ${token}` },
        signal: AbortSignal.timeout(500),
      });
      if (response.ok && (await response.json()).status === 'ok') { healthy = true; break; }
    } catch { /* Wait for the restored server to connect to its fresh database. */ }
    await new Promise(resolve => setTimeout(resolve, 200));
  }
  if (!healthy) {
    const state = spawnSync('docker', ['inspect', '-f', '{{.State.Status}} {{.State.ExitCode}} {{.State.Error}}', restoreAppName], {
      encoding: 'utf8', timeout: 3000,
    });
    const logs = spawnSync('docker', ['logs', restoreAppName], { encoding: 'utf8', timeout: 3000, maxBuffer: 1024 * 1024 });
    const safeLogs = `${logs.stdout || ''}${logs.stderr || ''}`
      .replaceAll(token, '[redacted-token]')
      .replaceAll(dbPassword, '[redacted-db-password]')
      .replaceAll(appPassword, '[redacted-app-password]')
      .replaceAll(migratePassword, '[redacted-migrate-password]')
      .replaceAll(encodeURIComponent(dbPassword), '[redacted-db-password]')
      .replaceAll(encodeURIComponent(appPassword), '[redacted-app-password]')
      .split('\n').slice(-30).join('\n');
    assert.fail(`rDNS did not start against the restored PostgreSQL instance; state=${state.stdout?.trim()}; logs:\n${safeLogs}`);
  }
  const restoredZone = await request(restoredBase, 'GET', zonePath);
  assert.equal(restoredZone.data.active, true);
  const restoredRecords = await request(restoredBase, 'GET', `${zonePath}/records?limit=1000`);
  assert.equal(restoredRecords.data.next_cursor, null);
  assert.ok(restoredRecords.data.items.some(item => item.name === owner && item.rtype === 'A' && item.rdata === address && item.ttl === 300));
  for (const dnssecRecord of dnssecRecords) {
    assert.ok(restoredRecords.data.items.some(item => item.name === dnssecRecord.name
      && item.rtype === dnssecRecord.rtype && item.rdata === dnssecRecord.rdata && item.ttl === 300 && item.active),
    `REST did not return restored ${dnssecRecord.rtype} data`);
  }
  const answers = await dnsQuery(owner);
  assert.ok(answers.some(item => item.type === 1 && item.klass === 1 && item.data.equals(Buffer.from([192, 0, 2, 241]))),
    'restored rDNS did not serve the restored A record over authoritative UDP');
  const dnskeyAnswers = await dnsQuery(zone, 48);
  const dsAnswers = await dnsQuery(childZone, 43);
  const rrsigAnswers = await dnsQuery(zone, 46);
  for (const algorithm of dnssecAlgorithms) {
    const expected = dnssecWireFixtures(algorithm);
    assert.ok(dnskeyAnswers.some(item => item.type === 48 && item.data.equals(expected.dnskey)),
      `restored DNSKEY algorithm ${algorithm} RDATA differs on authoritative UDP`);
    assert.ok(dsAnswers.some(item => item.type === 43 && item.data.equals(expected.ds)),
      `restored DS algorithm ${algorithm} RDATA differs on authoritative UDP`);
    assert.ok(rrsigAnswers.some(item => item.type === 46 && item.data.equals(expected.rrsig)),
      `restored RRSIG algorithm ${algorithm} RDATA differs on authoritative UDP`);
  }
  for (const [rtype, name, typeCode] of [['DNSKEY', zone, 48], ['DS', childZone, 43], ['RRSIG', zone, 46]]) {
    const dnssecAnswers = await dnsQuery(name, typeCode);
    assert.ok(dnssecAnswers.some(item => item.type === typeCode && item.klass === 1),
      `restored rDNS did not serve the restored ${rtype} RRset over authoritative UDP`);
  }
  console.log('PASS PostgreSQL backup/restore preserves A, DS, DNSKEY, and RRSIG data through database rows, authenticated REST, and authoritative UDP');

  // OPS-006: verify neither REST API responses nor MCP tool catalog expose
  // database credentials, connection URLs, or database dump endpoints.
  for (const endpoint of ['/api/v1/health', '/api/v1/capabilities', '/api/v1/runtime/stats', '/api/v1/zones', '/api/v1/audit']) {
    const res = await fetch(`${restoredBase}${endpoint}`, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(3000),
    });
    const text = await res.text();
    assert.equal(res.status, 200, `GET ${endpoint} failed: ${res.status}`);
    assert.ok(!text.includes(dbPassword), `${endpoint} leaked database password`);
    assert.ok(!text.includes(encodeURIComponent(dbPassword)), `${endpoint} leaked URL-encoded database password`);
    for (const [label, secret] of [['application role', appPassword], ['migration role', migratePassword]]) {
      assert.ok(!text.includes(secret) && !text.includes(encodeURIComponent(secret)), `${endpoint} leaked the ${label} password`);
    }
    assert.ok(!/postgres(?:ql)?:\/\//i.test(text), `${endpoint} leaked PostgreSQL connection URL`);
  }
  const dumpEndpoint = await fetch(`${restoredBase}/api/v1/backup`, {
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    signal: AbortSignal.timeout(3000),
  });
  assert.equal(dumpEndpoint.status, 404, 'REST API must not expose a raw database backup/dump route');
  const mcpPath = fileURLToPath(new URL('../../mcp/rdns_mcp.py', import.meta.url));
  const mcpList = spawnSync('python3', [mcpPath], {
    input: `${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })}\n`,
    encoding: 'utf8',
    timeout: 5000,
    env: { ...process.env, RDNS_API_URL: restoredBase, RDNS_API_TOKEN: token },
  });
  assert.equal(mcpList.status, 0, `MCP tools/list failed: ${mcpList.stderr}`);
  const mcpTools = JSON.parse(mcpList.stdout.trim()).result.tools.map(t => t.name);
  assert.ok(
    !mcpTools.some(name => /backup|dump|pg_dump|database_url|credentials/i.test(name)),
    `MCP tool list must not expose database dumps or credentials: ${mcpTools.join(', ')}`,
  );
  console.log('PASS OPS-006 backup/restore verified and API/MCP never expose database credentials or dumps');

  docker(['exec', restoreDbName, 'createdb', '-h', '127.0.0.1', '-U', 'rdns', 'rdns_migration_failure']);
  docker(['exec', restoreDbName, 'psql', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_migration_failure',
    '-v', 'ON_ERROR_STOP=1', '-c',
    'CREATE TABLE zones (id BIGSERIAL PRIMARY KEY); CREATE TABLE records (id BIGSERIAL PRIMARY KEY, zone_id BIGINT);']);
  docker(['exec', '-e', `RDNS_APP_PASSWORD=${appPassword}`, '-e', `RDNS_MIGRATE_PASSWORD=${migratePassword}`,
    restoreDbName, 'psql', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_migration_failure', '-v', 'ON_ERROR_STOP=1', '-f', '/tmp/db-init.sql']);

  const brokenMigrationStart = spawnSync('docker', ['run', '--rm', '--name', `${project}-migration-failure`,
    '--network', network,
    '-e', 'RDNS_MIGRATE_DATABASE_URL', appImage, '--migrate-only'], {
    encoding: 'utf8', timeout: 20000, maxBuffer: 2 * 1024 * 1024,
    env: {
      ...process.env,
      RDNS_MIGRATE_DATABASE_URL: `postgres://rdns_migrate:${encodeURIComponent(migratePassword)}@${restoreDbName}:5432/rdns_migration_failure`,
    },
  });
  assert.notEqual(brokenMigrationStart.status, 0, 'rdns --migrate-only unexpectedly succeeded against a schema that makes its migration fail');
  const failureOutput = `${brokenMigrationStart.stdout || ''}${brokenMigrationStart.stderr || ''}`
    .replaceAll(token, '[redacted-token]')
    .replaceAll(dbPassword, '[redacted-db-password]')
    .replaceAll(appPassword, '[redacted-app-password]')
    .replaceAll(migratePassword, '[redacted-migrate-password]')
    .replaceAll(encodeURIComponent(dbPassword), '[redacted-db-password]')
    .replaceAll(encodeURIComponent(appPassword), '[redacted-app-password]')
    .replaceAll(encodeURIComponent(migratePassword), '[redacted-migrate-password]');
  assert.match(failureOutput, /migration|idx_records_name_rtype|already exists|column.*does not exist/i,
    'migration failure did not report the intentional schema conflict');
  const migrationState = docker(['exec', restoreDbName, 'psql', '-h', '127.0.0.1', '-U', 'rdns', '-d', 'rdns_migration_failure',
    '-v', 'ON_ERROR_STOP=1', '-t', '-A', '-F', '|', '-c',
    "SELECT to_regclass('public.idx_records_zone_id') IS NULL; SELECT count(*) FROM _sqlx_migrations WHERE version = 20260330115614"]);
  assert.equal(migrationState, 't\n0', 'failed migration left a partial index or was recorded as successful');

  const serverStart = spawnSync('docker', ['run', '--rm', '--name', `${project}-server-failure`,
    '--network', network, '-v', `${configPath}:/etc/rdns/rdns.toml:ro`,
    '-e', 'RDNS_DATABASE_URL', '-e', 'RDNS_API_TOKEN', appImage], {
    encoding: 'utf8', timeout: 20000, maxBuffer: 2 * 1024 * 1024,
    env: {
      ...process.env,
      RDNS_DATABASE_URL: `postgres://rdns_app:${encodeURIComponent(appPassword)}@${restoreDbName}:5432/rdns_migration_failure`,
      RDNS_API_TOKEN: token,
    },
  });
  assert.notEqual(serverStart.status, 0, 'rDNS server unexpectedly started against unmigrated database');
  const serverOutput = `${serverStart.stdout || ''}${serverStart.stderr || ''}`;
  assert.match(serverOutput, /--migrate-only/, 'server output must name --migrate-only');
  assert.match(serverOutput, /RDNS_MIGRATE_DATABASE_URL/, 'server output must name RDNS_MIGRATE_DATABASE_URL');
  assert.ok(!serverOutput.includes('postgres://'), 'server output must not leak database URL');
  console.log('PASS failed SQLx migration aborts startup and rolls back prior DDL in that migration transaction');
} finally {
  rmSync(tempDir, { recursive: true, force: true });
}
