import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { createInterface } from 'node:readline';
import { createConnection } from 'node:net';
import { readFileSync } from 'node:fs';
import { chromium } from 'playwright';

const apiUrl = process.env.RDNS_PARITY_API_URL;
const uiUrl = process.env.RDNS_PARITY_UI_URL;
const envFile = process.env.RDNS_PARITY_ENV_FILE;
const cliPath = process.env.RDNS_PARITY_CLI;
const mcpPath = process.env.RDNS_PARITY_MCP;
const dnsPort = Number(process.env.RDNS_PARITY_DNS_PORT);
const composeFile = process.env.RDNS_PARITY_COMPOSE_FILE;
const composeProject = process.env.RDNS_PARITY_PROJECT;
assert.ok(apiUrl && uiUrl && envFile && cliPath && mcpPath, 'run tests/parity/run.sh to provide an isolated stack');
assert.ok(dnsPort && composeFile && composeProject, 'isolated DNS listener settings are missing');

const secrets = Object.fromEntries(readFileSync(envFile, 'utf8').trim().split('\n').map(line => line.split(/=(.*)/s).slice(0, 2)));
const token = secrets.RDNS_PARITY_API_TOKEN;
assert.ok(token && token.length >= 32, 'isolated API token is missing');
const zone = `parity-${Math.random().toString(16).slice(2, 10)}.test.`;
const zoneSegment = encodeURIComponent(zone.slice(0, -1));
const zonePath = `/api/v1/zones/${zoneSegment}`;
const pass = label => console.log(`PASS ${label}`);
let zoneCreated = false;
// True only while the outage check has PostgreSQL stopped: health then answers 503 by contract (SEC-001).
let databaseOutage = false;

const ianaRrtypeSnapshot = JSON.parse(readFileSync(new URL('../../spec/iana/dns-rrtypes.json', import.meta.url), 'utf8'));
const uiRecordTypesSource = readFileSync(new URL('../src/lib/recordTypes.ts', import.meta.url), 'utf8');
const uiRecordTypesMatch = uiRecordTypesSource.match(/RECORD_TYPES\s*=\s*\[(.*?)\]\s+as const/s);
assert.ok(uiRecordTypesMatch, 'UI record-type source is missing its RECORD_TYPES declaration');
const advertisedRrtypeNames = new Set([...uiRecordTypesMatch[1].matchAll(/'([A-Z][A-Z0-9-]*)'/g)].map(match => match[1]));
const genericAssignedRrtypes = ianaRrtypeSnapshot.records
  .filter(record => record.category === 'assigned_data_type' && !advertisedRrtypeNames.has(record.type) && record.type !== 'SOA')
  .map(record => ({ name: record.type, code: Number(record.value) }));
assert.equal(genericAssignedRrtypes.length, 47, 'IANA snapshot or UI advertised RR set changed; review generic parity coverage');

function genericAssignedRdata(code) {
  if (code === 24) {
    const fixed = Buffer.alloc(18);
    fixed.writeUInt16BE(1, 0); // SIG type covered: A
    fixed[2] = 8; // RSA/SHA-256
    fixed.writeUInt32BE(300, 4);
    fixed.writeUInt32BE(1893456000, 8);
    fixed.writeUInt32BE(1704067200, 12);
    fixed.writeUInt16BE(1, 16);
    return Buffer.concat([fixed, Buffer.from([0, 1])]); // root signer name and one signature octet
  }
  if (code === 26) return Buffer.from([0, 1, 0, 0]); // PX preference, MAP822 root, MAPX4000 root
  if (code === 34) return Buffer.from([1, 0x31, 0x32, 0x33]); // ATMA format 1 (E.164) + ASCII digits "123"
  if (code === 36) return Buffer.from([0, 1, 0]); // KX preference and root exchanger
  if (code === 38) return Buffer.from([0, 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]); // A6 prefix_len=0 + 2001:db8::1
  if (code === 42) return Buffer.from([0, 1, 24, 3, 192, 0, 2]); // APL 1:192.0.2.0/24
  if (code === 45) return Buffer.from([10, 0, 0]); // IPSECKEY precedence=10, gateway=none, alg=none
  if (code === 49) return Buffer.from([0, 1, 1, 0xab]); // DHCID identifier=1, digest_type=1, 1-byte payload
  if (code === 55) return Buffer.from([4, 1, 0, 1, 1, 2, 3, 4, 1, 0]); // HIP HIT, key, and one root rendezvous server
  if (code === 56 || code === 99 || code === 258 || code === 261) return Buffer.from([2, 0x6f, 0x6b]); // NINFO/SPF/AVC/RESINFO character-string "ok"
  if (code === 57) return Buffer.from([0, 0, 3, 8, 1, 2, 3, 4]); // RKEY flags=0, protocol=3, alg=8, key bytes
  if (code === 58) return Buffer.from([0, 0]); // TALINK prev="." next="."
  if (code === 66) return Buffer.from([0, 43, 1, 0, 53, 0]); // DSYNC CDS NOTIFY 53 .
  if (code === 101 || code === 102) return Buffer.from([0, 0, 3, 232]); // UID/GID 32-bit uint (1000)
  if (code === 104) return Buffer.from([0, 1, 1, 2, 3, 4, 5, 6, 7, 8]); // NID preference and 64-bit node identifier
  if (code === 105) return Buffer.from([0, 1, 192, 0, 2, 1]); // L32 preference and locator
  if (code === 106) return Buffer.from([0, 1, 1, 2, 3, 4, 5, 6, 7, 8]); // L64 preference and locator
  if (code === 107) return Buffer.from([0, 1, 0]); // LP preference and root FQDN
  if (code === 108) return Buffer.from([1, 2, 3, 4, 5, 6]); // EUI-48
  if (code === 109) return Buffer.from([1, 2, 3, 4, 5, 6, 7, 8]); // EUI-64
  if (code === 259) return Buffer.from([0, 0, 0, 1, 0, 0, 0, 1, 1, 0, 1]); // DOA enterprise=1, type=1, loc=1, media="", data=0x01
  if (code === 260) return Buffer.from([10, 0]); // AMTRELAY precedence=10, D=0, type=0 (no relay)
  if (code === 32768 || code === 32769) return Buffer.from([0x12, 0x34, 8, 2, ...Array(32).fill(0xab)]); // TA/DLV DS-format SHA-256
  return Buffer.from([1, 2, 3]);
}

async function rest(method, path, body, { etag, expected = 200 } = {}) {
  const headers = { Authorization: `Bearer ${token}`, Accept: 'application/json' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (etag) headers['If-Match'] = etag;
  const response = await fetch(`${apiUrl}${path}`, { method, headers, body: body === undefined ? undefined : JSON.stringify(body) });
  const raw = await response.text();
  assert.equal(response.status, expected, `${method} ${path}: expected ${expected}, received ${response.status}: ${raw}`);
  return { data: raw ? JSON.parse(raw) : undefined, etag: response.headers.get('etag'), response };
}

/** Reads a whole collection by following next_cursor (API-002), sending the same filters (and sort) with every page. */
async function restList(path, filters = {}, limit = '1000') {
  const items = [];
  let cursor = null;
  do {
    const query = new URLSearchParams({ ...filters, limit });
    if (cursor) query.set('cursor', cursor);
    const page = (await rest('GET', `${path}?${query}`)).data;
    assert.ok(Array.isArray(page.items), `${path}: list response has no items array`);
    items.push(...page.items);
    cursor = page.next_cursor;
  } while (cursor);
  return items;
}

function cliRaw(args) {
  return spawnSync(cliPath, ['--url', apiUrl, ...args], {
    encoding: 'utf8',
    env: { ...process.env, RDNS_API_TOKEN: token },
    timeout: 15000,
  });
}

function cli(args, expectedStatus = 0) {
  const result = cliRaw(args);
  assert.equal(result.status, expectedStatus, `rdns-admin ${args.join(' ')}: ${result.stderr || result.stdout}`);
  return result.stdout.trim() ? JSON.parse(result.stdout) : undefined;
}

function startMcp() {
  const process = spawn('python3', [mcpPath], {
    stdio: ['pipe', 'pipe', 'pipe'],
    env: { ...processEnv(), RDNS_API_URL: apiUrl, RDNS_API_TOKEN: token },
  });
  const lines = createInterface({ input: process.stdout });
  const pending = new Map();
  let requestId = 0;
  let stderr = '';
  process.stderr.setEncoding('utf8').on('data', chunk => { stderr += chunk; });
  lines.on('line', line => {
    let message;
    try { message = JSON.parse(line); } catch { return; }
    const resolve = pending.get(message.id);
    if (resolve) { pending.delete(message.id); resolve(message); }
  });
  const request = (method, params = {}) => new Promise((resolve, reject) => {
    const id = ++requestId;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error(`MCP ${method} timed out`)); }, 15000);
    pending.set(id, message => { clearTimeout(timer); resolve(message); });
    process.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
  });
  return {
    process,
    get stderr() { return stderr; },
    request,
    async call(name, args = {}) {
      const message = await request('tools/call', { name, arguments: args });
      const result = message.result;
      const text = result?.content?.[0]?.text ?? '';
      return result?.isError ? { isError: true, text } : { isError: false, value: text ? JSON.parse(text) : undefined };
    },
    close: async () => {
      process.stdin.end();
      const code = await new Promise(resolve => process.once('exit', resolve));
      lines.close();
      assert.equal(code, 0, `MCP exited with stderr: ${stderr}`);
      assert.equal(stderr, '', `MCP wrote to stderr: ${stderr}`);
    },
  };
}

function processEnv() { return process.env; }

function encodeDnsName(name) {
  const normalized = name.replace(/\.$/, '');
  if (!normalized) return Buffer.from([0]);
  return Buffer.concat([...normalized.split('.').map(label => {
    const bytes = Buffer.from(label, 'ascii');
    return Buffer.concat([Buffer.from([bytes.length]), bytes]);
  }), Buffer.from([0])]);
}

function encodeIpv6(address) {
  const halves = address.split('::');
  assert.ok(halves.length <= 2, `invalid IPv6 fixture: ${address}`);
  const left = halves[0] ? halves[0].split(':') : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':') : [];
  const missing = 8 - left.length - right.length;
  assert.ok(halves.length === 2 ? missing > 0 : missing === 0, `invalid IPv6 fixture: ${address}`);
  const words = [...left, ...Array(missing).fill('0'), ...right];
  assert.equal(words.length, 8, `invalid IPv6 fixture: ${address}`);
  return Buffer.concat(words.map(word => {
    const value = Number.parseInt(word, 16);
    assert.ok(Number.isInteger(value) && value >= 0 && value <= 0xffff, `invalid IPv6 word: ${word}`);
    const encoded = Buffer.alloc(2);
    encoded.writeUInt16BE(value);
    return encoded;
  }));
}

function skipDnsName(packet, offset) {
  while (offset < packet.length) {
    const length = packet[offset];
    if ((length & 0xc0) === 0xc0) return offset + 2;
    offset += 1;
    if (length === 0) return offset;
    offset += length;
  }
  throw new Error('truncated DNS name in response');
}

function expandDnsName(packet, offset) {
  const labels = [];
  let cursor = offset;
  let resumeAt = null;
  let steps = 0;
  while (cursor < packet.length && steps++ <= packet.length) {
    const length = packet[cursor];
    if ((length & 0xc0) === 0xc0) {
      assert.ok(cursor + 1 < packet.length, 'truncated compressed DNS name');
      const target = ((length & 0x3f) << 8) | packet[cursor + 1];
      if (resumeAt === null) resumeAt = cursor + 2;
      cursor = target;
      continue;
    }
    assert.equal(length & 0xc0, 0, 'unsupported DNS label encoding');
    cursor += 1;
    if (length === 0) {
      labels.push(Buffer.from([0]));
      return { wire: Buffer.concat(labels), nextOffset: resumeAt ?? cursor };
    }
    assert.ok(cursor + length <= packet.length, 'truncated DNS label');
    labels.push(Buffer.from([length]), packet.subarray(cursor, cursor + length));
    cursor += length;
  }
  throw new Error('invalid or cyclic compressed DNS name');
}

function dnsNameFromWire(wire) {
  const labels = [];
  for (let offset = 0; offset < wire.length;) {
    const length = wire[offset++];
    if (length === 0) return `${labels.join('.')}.`;
    labels.push(wire.subarray(offset, offset + length).toString('ascii'));
    offset += length;
  }
  throw new Error('unterminated DNS name in wire data');
}

function dnsRecord(name, queryType, { dnssecOk = false, allowNonAuthoritative = false, qclass = 1 } = {}) {
  const socket = createSocket('udp4');
  const id = Math.floor(Math.random() * 0x10000);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(1, 4);
  if (dnssecOk) header.writeUInt16BE(1, 10);
  const question = Buffer.concat([encodeDnsName(name), Buffer.from([queryType >> 8, queryType & 0xff, qclass >> 8, qclass & 0xff])]);
  const opt = dnssecOk ? Buffer.from([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]) : Buffer.alloc(0);
  const request = Buffer.concat([header, question, opt]);
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(new Error('DNS query timed out')), 1500);
    const finish = (error, answer) => {
      clearTimeout(timer);
      socket.close();
      if (error) reject(error);
      else resolve(answer);
    };
    socket.once('error', error => finish(error));
    socket.once('message', response => {
      try {
        assert.equal(response.readUInt16BE(0), id, 'DNS response ID differs');
        const flags = response.readUInt16BE(2);
        if (!allowNonAuthoritative) assert.ok(flags & 0x0400, 'DNS response is not authoritative');
        if (!allowNonAuthoritative) assert.equal(flags & 0x000f, 0, 'DNS response returned an error code');
        const questionCount = response.readUInt16BE(4);
        const answerCount = response.readUInt16BE(6);
        const authorityCount = response.readUInt16BE(8);
        const additionalCount = response.readUInt16BE(10);
        let offset = 12;
        for (let i = 0; i < questionCount; i += 1) offset = skipDnsName(response, offset) + 4;
        const records = [];
        const additional = [];
        for (const [section, count] of [['answer', answerCount], ['authority', authorityCount], ['additional', additionalCount]]) {
          for (let i = 0; i < count; i += 1) {
            const ownerName = expandDnsName(response, offset);
            const owner = dnsNameFromWire(ownerName.wire);
            offset = ownerName.nextOffset;
            const type = response.readUInt16BE(offset);
            const ttl = response.readUInt32BE(offset + 4);
            const length = response.readUInt16BE(offset + 8);
            offset += 10;
            let data = response.subarray(offset, offset + length);
            if ([2, 5, 12, 39].includes(type)) {
              data = expandDnsName(response, offset).wire;
            } else if (type === 6) {
              const mname = expandDnsName(response, offset);
              const rname = expandDnsName(response, mname.nextOffset);
              data = Buffer.concat([mname.wire, rname.wire, response.subarray(rname.nextOffset, offset + length)]);
            } else if (type === 15 || type === 21) {
              data = Buffer.concat([data.subarray(0, 2), expandDnsName(response, offset + 2).wire]);
            }
            const record = { owner, type, ttl, data };
            if (section === 'answer') records.push(record);
            if (section === 'additional') additional.push(record);
            offset += length;
          }
        }
        Object.defineProperty(records, 'additional', { value: additional });
        Object.defineProperty(records, 'authoritative', { value: Boolean(flags & 0x0400) });
        Object.defineProperty(records, 'rcode', { value: flags & 0x000f });
        finish(null, records);
      } catch (error) {
        finish(error);
      }
    });
    socket.send(request, dnsPort, '127.0.0.1', error => { if (error) finish(error); });
  });
}

function dnsWireQuery(name, queryType, { tcp = false, dnssecOk = false, checkingDisabled = false } = {}) {
  const id = Math.floor(Math.random() * 0x10000);
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100 | (checkingDisabled ? 0x0010 : 0), 2);
  header.writeUInt16BE(1, 4);
  if (dnssecOk) header.writeUInt16BE(1, 10);
  const question = Buffer.concat([encodeDnsName(name), Buffer.from([queryType >> 8, queryType & 0xff, 0, 1])]);
  const opt = dnssecOk ? Buffer.from([0, 0, 41, 4, 208, 0, 0, 128, 0, 0, 0]) : Buffer.alloc(0);
  const request = Buffer.concat([header, question, opt]);

  if (!tcp) {
    const socket = createSocket('udp4');
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => finish(new Error('DNS wire query timed out')), 3000);
      const finish = (error, response) => {
        clearTimeout(timer);
        socket.close();
        if (error) reject(error);
        else resolve({ id, response });
      };
      socket.once('error', error => finish(error));
      socket.once('message', response => finish(null, response));
      socket.send(request, dnsPort, '127.0.0.1', error => { if (error) finish(error); });
    });
  }

  const socket = createConnection({ host: '127.0.0.1', port: dnsPort });
  return new Promise((resolve, reject) => {
    let received = Buffer.alloc(0);
    const timer = setTimeout(() => finish(new Error('DNS/TCP wire query timed out')), 5000);
    const finish = (error, response) => {
      clearTimeout(timer);
      socket.destroy();
      if (error) reject(error);
      else resolve({ id, response });
    };
    socket.once('error', error => finish(error));
    socket.on('connect', () => socket.write(Buffer.concat([Buffer.from([request.length >> 8, request.length & 0xff]), request])));
    socket.on('data', chunk => {
      received = Buffer.concat([received, chunk]);
      if (received.length < 2) return;
      const length = received.readUInt16BE(0);
      if (received.length >= length + 2) finish(null, received.subarray(2, length + 2));
    });
  });
}

async function assertNxnameFormerr(name, options = {}) {
  const { id, response } = await dnsWireQuery(name, 128, options);
  const qtypeOffset = 12 + encodeDnsName(name).length;
  assert.equal(response.readUInt16BE(0), id, 'NXNAME response ID differs');
  assert.ok(response.readUInt16BE(2) & 0x8000, 'NXNAME response lacks QR');
  assert.equal(response.readUInt16BE(2) & 0x000f, 1, 'explicit NXNAME query must return FORMERR');
  assert.equal(response.readUInt16BE(4), 1, 'NXNAME FORMERR must preserve one question');
  assert.equal(response.readUInt16BE(6), 0, 'NXNAME FORMERR must have no answers');
  assert.equal(response.readUInt16BE(qtypeOffset), 128, 'NXNAME QTYPE was not preserved');
  assert.equal(response.readUInt16BE(qtypeOffset + 2), 1, 'NXNAME QCLASS was not preserved');
  if (options.dnssecOk) {
    assert.equal(response.readUInt16BE(10), 1, 'EDNS NXNAME FORMERR must include OPT');
    assert.equal(response.readUInt16BE(qtypeOffset + 5), 41, 'EDNS NXNAME response record is not OPT');
  } else {
    assert.equal(response.readUInt16BE(10), 0, 'non-EDNS NXNAME response unexpectedly includes Additional data');
  }
  pass(`RFC 9824 explicit TYPE128 returns FORMERR (${options.tcp ? 'TCP' : 'UDP'}${options.dnssecOk ? ', EDNS/DO' : ''}${options.checkingDisabled ? ', CD' : ''})`);
}

function digAuthoritativeRecord(name, type, code, registryType = type) {
  const args = [
    '+time=2', '+tries=1', '+norecurse', '+noall', '+comments', '+question', '+answer',
    '@127.0.0.1', '-p', String(dnsPort), '-q', name,
  ];
  let result = spawnSync('dig', [...args, '-t', type], { encoding: 'utf8', timeout: 8000 });
  const questionType = output => output.match(/QUESTION SECTION:\s*\n;[^\n]*\sIN\s+(\S+)/i)?.[1];
  const requestedType = new RegExp(`^(?:${type}|TYPE${code}|${registryType})$`, 'i');
  if (!result.error && (result.status !== 0 || !requestedType.test(questionType(result.stdout) ?? ''))) {
    // Older BIND utilities may not know newer type mnemonics; TYPE#### is
    // the interoperable numeric query form for those implementations.
    result = spawnSync('dig', [...args, '-t', `TYPE${code}`], { encoding: 'utf8', timeout: 8000 });
  }
  assert.ok(!result.error, `BIND dig is required by the parity runner: ${result.error ?? ''}`);
  assert.equal(result.status, 0, `dig ${type} ${name} exited ${result.status}: ${result.stderr || result.stdout}`);
  assert.ok(requestedType.test(questionType(result.stdout) ?? ''),
    `dig did not send requested QTYPE ${type}/${code}:\n${result.stdout}`);
  assert.match(result.stdout, /status: NOERROR/, `dig ${type} ${name} did not return NOERROR:\n${result.stdout}`);
  assert.match(result.stdout, /flags:[^;]*\baa\b/i, `dig ${type} ${name} response was not authoritative:\n${result.stdout}`);
  const expectedType = new RegExp(`\\sIN\\s+(?:${type}|TYPE${code}|${registryType})\\s`, 'i');
  assert.match(result.stdout, expectedType, `dig did not decode the ${type} RR:\n${result.stdout}`);
  return result.stdout;
}

function connectIdleTcp() {
  const socket = createConnection({ host: '127.0.0.1', port: dnsPort });
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      socket.destroy();
      reject(new Error('TCP capacity fixture connection timed out'));
    }, 5000);
    socket.once('connect', () => {
      clearTimeout(timer);
      socket.on('error', () => {});
      resolve(socket);
    });
    socket.once('error', error => {
      clearTimeout(timer);
      reject(error);
    });
  });
}

function tcpDnsQuery(socket, name, id, timeoutMs = 15000) {
  const header = Buffer.alloc(12);
  header.writeUInt16BE(id, 0);
  header.writeUInt16BE(0x0100, 2);
  header.writeUInt16BE(1, 4);
  const query = Buffer.concat([header, encodeDnsName(name), Buffer.from([0, 1, 0, 1])]);
  socket.write(Buffer.concat([Buffer.from([query.length >> 8, query.length & 0xff]), query]));
  return new Promise((resolve, reject) => {
    let received = Buffer.alloc(0);
    const timer = setTimeout(() => finish(new Error('TCP capacity fixture query timed out')), timeoutMs);
    const finish = (error, response) => {
      clearTimeout(timer);
      socket.off('data', onData);
      if (error) reject(error);
      else resolve(response);
    };
    const onData = chunk => {
      received = Buffer.concat([received, chunk]);
      if (received.length < 2) return;
      const length = received.readUInt16BE(0);
      if (received.length < length + 2) return;
      const response = received.subarray(2, length + 2);
      try {
        assert.equal(response.readUInt16BE(0), id);
        assert.ok(response.readUInt16BE(2) & 0x0400, 'capacity fixture response is not authoritative');
        assert.ok(response.readUInt16BE(6) > 0, 'capacity fixture response has no answer');
        finish(null, response);
      } catch (error) {
        finish(error);
      }
    };
    socket.on('data', onData);
  });
}

async function waitForTcpCapacityRejection(name) {
  const socket = createConnection({ host: '127.0.0.1', port: dnsPort });
  try {
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('TCP capacity probe connection timed out')), 5000);
      socket.once('connect', () => { clearTimeout(timer); resolve(); });
      socket.once('error', error => { clearTimeout(timer); reject(error); });
    });
    // A published Docker port can complete its TCP handshake in the host
    // proxy before the container listener accepts it. Probe the DNS service
    // itself: a response means the 513th client exceeded the application cap.
    try {
      await tcpDnsQuery(socket, name, 513, 1500);
      return false;
    } catch (error) {
      if (error.message === 'TCP capacity fixture query timed out'
          || error.code === 'ECONNRESET' || error.code === 'ECONNREFUSED') return true;
      throw error;
    }
  } finally {
    socket.destroy();
  }
}

async function dnsA(name) {
  const records = await dnsRecord(name, 1);
  return records.filter(record => record.type === 1 && record.data.length === 4).map(record => [...record.data].join('.'));
}

function compose(args, timeout = 15000) {
  const result = spawnSync('docker', ['compose', '--project-name', composeProject, '--env-file', envFile,
    '-f', composeFile, ...args], { encoding: 'utf8', timeout });
  assert.equal(result.status, 0, `docker compose ${args.join(' ')} failed: ${result.stderr || result.stdout}`);
  return result.stdout;
}

function sql(statement) {
  return compose(['exec', '-T', 'postgres', 'psql', '-U', 'rdns', '-d', 'rdns', '-v', 'ON_ERROR_STOP=1', '-c', statement]);
}

function scalar(statement) {
  return compose(['exec', '-T', 'postgres', 'psql', '-U', 'rdns', '-d', 'rdns', '-v', 'ON_ERROR_STOP=1', '-t', '-A', '-c', statement]).trim();
}

async function waitForAddress(name, expected, timeoutMs = 9000) {
  const deadline = Date.now() + timeoutMs;
  let last = [];
  while (Date.now() < deadline) {
    try { last = await dnsA(name); } catch { last = []; }
    if (last.includes(expected)) return Date.now();
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.fail(`authoritative wire answer did not become ${expected}; last answer: ${last}`);
}

async function waitForNoAddress(name, unexpected, timeoutMs = 9000) {
  const deadline = Date.now() + timeoutMs;
  let last = [];
  while (Date.now() < deadline) {
    try {
      const answers = await dnsRecord(name, 1, { allowNonAuthoritative: true });
      last = answers.filter(record => record.type === 1 && record.data.length === 4).map(record => [...record.data].join('.'));
    } catch { last = []; }
    if (!last.includes(unexpected)) return Date.now();
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.fail(`authoritative wire answer remained ${unexpected}; last answer: ${last}`);
}

async function verifyCatalogRecovery() {
  const owner = `recovery.${zone}`;
  assert.deepEqual(await dnsA(owner), ['192.0.2.21'], 'authoritative catalog did not initially contain the recovery fixture');
  const bump = `UPDATE zones SET revision = revision + 1, soa_serial = MOD(soa_serial + 1, 4294967296) WHERE name = '${zone}'`;
  try {
    sql('ALTER TABLE zones DISABLE TRIGGER zones_change_trigger');
    sql('ALTER TABLE records DISABLE TRIGGER records_change_trigger');
    sql(`UPDATE records SET rdata = '192.0.2.30' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
    sql(bump);
  } finally {
    sql('ALTER TABLE records ENABLE TRIGGER records_change_trigger');
    sql('ALTER TABLE zones ENABLE TRIGGER zones_change_trigger');
  }
  const lossStarted = Date.now();
  const lossVisible = await waitForAddress(owner, '192.0.2.30');
  assert.ok(lossVisible - lossStarted < 9000, 'missed-notification recovery exceeded its 9-second test bound');
  pass(`missed PostgreSQL notification reconciles to DNS wire in ${lossVisible - lossStarted} ms`);

  const listenSession = "datname = 'rdns' AND query LIKE 'LISTEN%' AND query LIKE '%rdns_zone_change%'";
  assert.equal(Number(scalar(`SELECT count(*) FROM pg_stat_activity WHERE ${listenSession}`)), 1,
    'could not identify exactly one isolated PostgreSQL LISTEN session');
  const terminated = scalar(`SELECT count(*) FROM pg_stat_activity WHERE ${listenSession} AND pg_terminate_backend(pid)`);
  assert.equal(Number(terminated), 1, 'could not terminate the isolated PostgreSQL LISTEN session');
  const reconnectStarted = Date.now();
  const reconnectDeadline = reconnectStarted + 8000;
  let listeners = 0;
  while (Date.now() < reconnectDeadline && listeners !== 1) {
    await new Promise(resolve => setTimeout(resolve, 100));
    listeners = Number(scalar(`SELECT count(*) FROM pg_stat_activity WHERE ${listenSession}`));
  }
  assert.equal(listeners, 1, 'PostgreSQL LISTEN backend did not reconnect after its session was terminated');
  sql(`UPDATE records SET rdata = '192.0.2.31' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
  sql(bump);
  const listenerRestartMs = (await waitForAddress(owner, '192.0.2.31')) - reconnectStarted;
  pass(`listener backend reconnects and subsequent notification reaches DNS wire (${listenerRestartMs} ms)`);

  try {
    sql('ALTER TABLE zones DISABLE TRIGGER zones_change_trigger');
    sql('ALTER TABLE records DISABLE TRIGGER records_change_trigger');
    sql(`UPDATE records SET rdata = 'not-an-ip-address' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
    sql(bump);
  } finally {
    sql('ALTER TABLE records ENABLE TRIGGER records_change_trigger');
    sql('ALTER TABLE zones ENABLE TRIGGER zones_change_trigger');
  }
  const failureDeadline = Date.now() + 7000;
  let logs = '';
  while (Date.now() < failureDeadline && !logs.includes('Zone reconciliation failed')) {
    await new Promise(resolve => setTimeout(resolve, 100));
    logs = compose(['logs', '--no-color', 'rdns']);
  }
  assert.ok(logs.includes('Zone reconciliation failed'), 'invalid PostgreSQL snapshot was not observed by reconciliation');
  assert.deepEqual(await dnsA(owner), ['192.0.2.31'], 'failed zone load replaced the last known-good serving version');
  try {
    sql('ALTER TABLE zones DISABLE TRIGGER zones_change_trigger');
    sql('ALTER TABLE records DISABLE TRIGGER records_change_trigger');
    sql(`UPDATE records SET rdata = '192.0.2.32' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
    sql(bump);
  } finally {
    sql('ALTER TABLE records ENABLE TRIGGER records_change_trigger');
    sql('ALTER TABLE zones ENABLE TRIGGER zones_change_trigger');
  }
  const repairStarted = Date.now();
  const repairVisible = await waitForAddress(owner, '192.0.2.32');
  assert.ok(repairVisible - repairStarted < 9000, 'repaired zone did not return to the DNS wire within the test bound');
  pass(`failed zone load preserves last known-good wire answer; repaired data returns in ${repairVisible - repairStarted} ms`);

  try {
    sql('ALTER TABLE zones DISABLE TRIGGER zones_change_trigger');
    sql('ALTER TABLE records DISABLE TRIGGER records_change_trigger');
    sql(`UPDATE records SET rclass = 'CH' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
    sql(bump);
  } finally {
    sql('ALTER TABLE records ENABLE TRIGGER records_change_trigger');
    sql('ALTER TABLE zones ENABLE TRIGGER zones_change_trigger');
  }
  const classFailureDeadline = Date.now() + 7000;
  logs = '';
  while (Date.now() < classFailureDeadline && !logs.includes('record class does not match the zone class')) {
    await new Promise(resolve => setTimeout(resolve, 100));
    logs = compose(['logs', '--no-color', 'rdns']);
  }
  assert.equal(scalar(`SELECT rclass FROM records WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`), 'CH',
    'legacy class mutation did not reach PostgreSQL');
  assert.ok(logs.includes('record class does not match the zone class'),
    `mixed-class PostgreSQL row was not rejected with a class-specific diagnostic; recent logs: ${logs.slice(-5000)}`);
  assert.deepEqual(await dnsA(owner), ['192.0.2.32'], 'mixed-class database snapshot replaced the last known-good zone');
  try {
    sql('ALTER TABLE zones DISABLE TRIGGER zones_change_trigger');
    sql('ALTER TABLE records DISABLE TRIGGER records_change_trigger');
    sql(`UPDATE records SET rclass = 'IN', rdata = '192.0.2.33' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
    sql(bump);
  } finally {
    sql('ALTER TABLE records ENABLE TRIGGER records_change_trigger');
    sql('ALTER TABLE zones ENABLE TRIGGER zones_change_trigger');
  }
  await waitForAddress(owner, '192.0.2.33');
  sql(`UPDATE records SET rdata = '192.0.2.32' WHERE zone_id = (SELECT id FROM zones WHERE name = '${zone}') AND name = '${owner}' AND rtype = 'A'`);
  sql(bump);
  await waitForAddress(owner, '192.0.2.32');
  pass('AUTH-010 rejects a persisted mixed-class row with diagnostics, retains the last good answer, and recovers after repair');
}

async function verifyTransactionRollback() {
  const stableOwner = `recovery.${zone}`;
  const failedOwner = `transaction-failure.${zone}`;
  const expectedAddress = '192.0.2.32';
  assert.deepEqual(await dnsA(stableOwner), [expectedAddress],
    'the committed baseline record must be served before injecting the database failure');
  const zoneBeforeResponse = await rest('GET', zonePath);
  const zoneBefore = zoneBeforeResponse.data;
  const triggerName = 'rdns_parity_reject_zone_revision';
  const functionName = 'rdns_parity_reject_zone_revision_fn';
  sql(`CREATE OR REPLACE FUNCTION ${functionName}() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN IF NEW.name = '${zone}' AND NEW.revision <> OLD.revision THEN RAISE EXCEPTION 'injected ARCH-003 revision write failure'; END IF; RETURN NEW; END $$`);
  sql(`CREATE TRIGGER ${triggerName} BEFORE UPDATE ON zones FOR EACH ROW EXECUTE FUNCTION ${functionName}()`);
  try {
    // create_record inserts the candidate row before bump_serial updates the
    // zone revision. Rejecting that later statement must roll back the insert.
    const failure = await rest('POST', `${zonePath}/records`, {
      name: failedOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.250', active: true,
    }, { etag: zoneBeforeResponse.etag, expected: 500 });
    assert.ok(failure.data?.error, 'injected persistence failure should return a structured API error');
    // MGMT-025: the code is internal and the body carries the request ID but
    // neither the database message nor any SQL.
    assert.equal(failure.data.code, 'internal');
    assert.match(failure.data.request_id ?? '', /^[0-9a-f]{32}$/);
    assert.doesNotMatch(JSON.stringify(failure.data), /injected|ARCH-003|revision write|zones|trigger|sqlstate|P0001/i,
      'an internal error body must not expose database details');

    const rows = (await restList(`${zonePath}/records`));
    assert.equal(rows.some(record => record.name === failedOwner), false,
      'failed transaction candidate must not remain in committed record rows');
    assert.equal(Number(scalar(`SELECT count(*) FROM records WHERE name = '${failedOwner}'`)), 0,
      'failed transaction candidate must be absent from PostgreSQL');
    const zoneAfter = (await rest('GET', zonePath)).data;
    assert.equal(zoneAfter.revision, zoneBefore.revision,
      'failed transaction must not publish a new management revision');
    assert.equal(zoneAfter.soa_serial, zoneBefore.soa_serial,
      'failed transaction must not advance the SOA serial');
    assert.deepEqual(await dnsA(stableOwner), [expectedAddress],
      'failed transaction must leave the last committed authoritative wire answer unchanged');
    const failedOwnerResponse = await dnsRecord(failedOwner, 1, { allowNonAuthoritative: true });
    assert.equal(failedOwnerResponse.authoritative, true,
      'failed transaction candidate must be answered by the authoritative catalog');
    assert.equal(failedOwnerResponse.rcode, 3,
      'failed transaction candidate must remain NXDOMAIN on authoritative wire');
    assert.equal(failedOwnerResponse.length, 0,
      'failed transaction candidate must not appear in authoritative answers');
    pass('ARCH-003 injected mid-transaction failure rolls back the row, revision, SOA serial, and DNS catalog');
  } finally {
    sql(`DROP TRIGGER IF EXISTS ${triggerName} ON zones`);
    sql(`DROP FUNCTION IF EXISTS ${functionName}()`);
  }
}

/** Reads each readiness item of the status page: its state text and the raw server value it shows. */
async function readStatusPage(tab) {
  await tab.locator('[data-status-item="process"] [data-server-value]').waitFor();
  return tab.locator('[data-status-item]').evaluateAll(items => Object.fromEntries(items.map(item => [
    item.getAttribute('data-status-item'),
    {
      text: item.querySelector('[data-status-text]')?.textContent ?? null,
      value: item.querySelector('[data-server-value]')?.textContent ?? null,
    },
  ])));
}

async function refreshStatusPage(tab) {
  const refresh = tab.getByRole('button', { name: 'Refresh', exact: true });
  await Promise.all([
    tab.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/health', { timeout: 20000 }),
    refresh.click(),
  ]);
  await refresh.and(tab.locator(':enabled')).waitFor({ timeout: 20000 });
}

async function verifyAuthoritativeDuringDatabaseOutage() {
  const owner = `recovery.${zone}`;
  const expected = '192.0.2.32';
  assert.deepEqual(await dnsA(owner), [expected],
    'the last committed catalog answer must be loaded before stopping PostgreSQL');
  // A second tab, signed in while PostgreSQL is up, watches the status page through the outage.
  // It has no 5xx listener: the 503 it reads here is the expected answer.
  const statusTab = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  try {
    statusTab.setDefaultTimeout(20000);
    await statusTab.goto(uiUrl, { waitUntil: 'networkidle' });
    await statusTab.getByLabel('Bearer token').fill(token);
    await statusTab.getByRole('button', { name: 'Sign in' }).click();
    await statusTab.getByRole('heading', { name: 'DNS zones' }).waitFor();
    await statusTab.getByRole('link', { name: 'Server status', exact: true }).click();
    await statusTab.getByRole('heading', { name: 'Server status', level: 1 }).waitFor();
    assert.equal((await readStatusPage(statusTab)).database.text, 'Ready', 'the database must be ready before the outage');

    databaseOutage = true;
    compose(['stop', 'postgres']);
    try {
      for (let attempt = 0; attempt < 10; attempt += 1) {
        assert.deepEqual(await dnsA(owner), [expected],
          `authoritative lookup ${attempt + 1} failed while PostgreSQL was stopped`);
      }
      pass('authoritative DNS answers 10 consecutive queries from its loaded catalog while PostgreSQL is stopped');

      const outageHealth = await rest('GET', '/api/v1/health', undefined, { expected: 503 });
      await refreshStatusPage(statusTab);
      await statusTab.locator('[data-status-item="database"][data-state="unavailable"]').waitFor();
      const shown = await readStatusPage(statusTab);
      assert.equal(shown.process.value, outageHealth.data.process);
      assert.equal(shown.process.text, 'Ready', 'process readiness must stay separate from the database during the outage');
      assert.equal(shown.database.value, outageHealth.data.database);
      assert.equal(shown.database.text, 'Unavailable');
      assert.equal(await statusTab.locator('[data-health-degraded]').textContent(),
        `Degraded: the server answered HTTP 503 with status "${outageHealth.data.status}".`);
      assert.deepEqual(await statusTab.locator('[data-status-warnings] li').allTextContents(), outageHealth.data.warnings,
        'warnings must stay visible while the database is down');
      assert.deepEqual(await statusTab.locator('[data-health-warnings] li').allTextContents(), outageHealth.data.warnings);
      assert.equal(outageHealth.data.process, 'ok', 'REST health must report the process ready during the outage');
      assert.equal(outageHealth.data.database, 'unavailable', 'REST health must report the database unavailable during the outage');
      pass('SEC-001 with PostgreSQL stopped, REST GET /api/v1/health answers 503 with process "ok" and database "unavailable", and the status page shows process Ready and database Unavailable as separate items, the HTTP 503 degraded notice, and the warnings');
    } finally {
      compose(['start', 'postgres']);
    }

    const deadline = Date.now() + 15000;
    let restored = false;
    while (Date.now() < deadline) {
      try {
        const response = await fetch(`${apiUrl}${zonePath}`, {
          headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
        });
        if (response.status === 200) {
          restored = true;
          break;
        }
      } catch { /* Wait for PostgreSQL health and pool reconnection. */ }
      await new Promise(resolve => setTimeout(resolve, 150));
    }
    assert.ok(restored, 'management API did not recover after PostgreSQL restarted');
    databaseOutage = false;
    assert.deepEqual(await dnsA(owner), [expected],
      'authoritative serving changed after PostgreSQL restarted');
    pass('management API and authoritative serving recover after PostgreSQL restart');

    await rest('GET', '/api/v1/health');
    await refreshStatusPage(statusTab);
    await statusTab.locator('[data-status-item="database"][data-state="ready"]').waitFor();
    assert.equal(await statusTab.locator('[data-health-degraded]').count(), 0, 'the degraded notice must clear once the database answers');
    pass('SEC-001 the status page shows the database Ready again and clears the degraded notice after PostgreSQL restarts');
  } finally {
    await statusTab.close();
  }
}

async function assertZoneAbsentFromDbAndCatalog(targetZone, timeoutMs = 9000) {
  const escaped = targetZone.replace(/'/g, "''");
  const zoneRows = Number(scalar(`SELECT count(*) FROM zones WHERE name = '${escaped}'`));
  assert.equal(zoneRows, 0, `VER-003: fixture zone ${targetZone} still has ${zoneRows} row(s) in PostgreSQL zones`);
  const recordRows = Number(scalar(`SELECT count(*) FROM records WHERE name = '${escaped}' OR name LIKE '%.${escaped}'`));
  assert.equal(recordRows, 0, `VER-003: fixture zone ${targetZone} still has ${recordRows} row(s) in PostgreSQL records`);
  const deadline = Date.now() + timeoutMs;
  let lastSoa;
  let lastNs;
  while (Date.now() < deadline) {
    lastSoa = await dnsRecord(targetZone, 6, { allowNonAuthoritative: true });
    lastNs = await dnsRecord(targetZone, 2, { allowNonAuthoritative: true });
    if (!lastSoa.authoritative && lastSoa.length === 0 && !lastNs.authoritative && lastNs.length === 0) {
      return;
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.fail(`VER-003: fixture zone ${targetZone} remained in the authoritative catalog (SOA aa=${lastSoa?.authoritative} len=${lastSoa?.length}, NS aa=${lastNs?.authoritative} len=${lastNs?.length})`);
}

async function cleanupZone({ strict = false } = {}) {
  try {
    const response = await fetch(`${apiUrl}${zonePath}`, {
      headers: { Authorization: `Bearer ${token}`, Accept: 'application/json' },
    });
    if (response.ok) {
      await rest('DELETE', `${zonePath}?confirm=${zoneSegment}`, undefined, {
        etag: response.headers.get('etag'),
        expected: 204,
      });
    } else if (response.status !== 404) {
      throw new Error(`GET ${zonePath} during cleanup returned HTTP ${response.status}`);
    }
    await assertZoneAbsentFromDbAndCatalog(zone);
    console.log('CLEANUP removed temporary parity zone and verified PostgreSQL + authoritative catalog absence');
  } catch (error) {
    console.error(`CLEANUP FAILED: ${error.message}`);
    if (strict) throw error;
  }
}

function normalizeZoneOutcome(item) {
  return {
    name: item.name,
    active: Boolean(item.active),
    soa_mname: item.soa_mname,
    soa_rname: item.soa_rname,
    soa_refresh: Number(item.soa_refresh),
    soa_retry: Number(item.soa_retry),
    soa_expire: Number(item.soa_expire),
    soa_minimum: Number(item.soa_minimum),
    soa_ttl: Number(item.soa_ttl),
  };
}

function normalizeRecordOutcome(item) {
  return {
    name: item.name,
    rtype: item.rtype,
    rclass: item.rclass,
    ttl: Number(item.ttl),
    rdata: item.rdata,
    active: Boolean(item.active),
  };
}

function normalizeRestError(result) {
  return {
    status: result.response.status,
    code: result.data?.code ?? null,
    field: result.data?.field ?? null,
    hasRequestId: typeof result.data?.request_id === 'string' && /^[0-9a-f]{32}$/.test(result.data.request_id),
  };
}

function normalizeTextApiError(text) {
  const statusMatch = text.match(/HTTP\s+(\d{3})\b/);
  const codeMatch = text.match(/\bcode:\s*([a-z0-9_]+)/);
  const fieldMatch = text.match(/\bfield:\s*([a-z0-9_.-]+)/);
  const reqMatch = text.match(/\brequest_id:\s*([0-9a-f]{32})\b/);
  return {
    status: statusMatch ? Number(statusMatch[1]) : null,
    code: codeMatch ? codeMatch[1] : null,
    field: fieldMatch ? fieldMatch[1] : null,
    hasRequestId: Boolean(reqMatch),
  };
}

async function verifyNormalizedThreeSurfaceParity() {
  const fixtureZone = `ver002-${Math.random().toString(16).slice(2, 10)}.test.`;
  const fixtureSeg = encodeURIComponent(fixtureZone.slice(0, -1));
  const fixturePath = `/api/v1/zones/${fixtureSeg}`;
  const mname = `ns1.${fixtureZone}`;
  const rname = `hostmaster.${fixtureZone}`;
  const hostOwner = `app.${fixtureZone}`;
  const txtOwner = `info.${fixtureZone}`;
  const outsideOwner = 'outside.invalid.';

  const runSurface = async surface => {
    let created = false;
    try {
      let zoneCreatedRes;
      let refusedActivateErr;
      let nsCreated;
      let zoneActivated;
      let aCreated;
      let txtCreated;
      let aRead;
      let aUpdated;
      let aDeactivated;
      let aReactivated;
      let invalidRecordErr;

      if (surface === 'rest') {
        const z = await rest('POST', '/api/v1/zones', { name: fixtureZone, soa_mname: mname, soa_rname: rname }, { expected: 201 });
        created = true;
        zoneCreatedRes = normalizeZoneOutcome(z.data);
        const refused = await rest('PATCH', fixturePath, { active: true }, { etag: z.etag, expected: 409 });
        refusedActivateErr = normalizeRestError(refused);
        const ns = await rest('POST', `${fixturePath}/records`, {
          name: fixtureZone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: mname, active: true,
        }, { etag: z.etag, expected: 201 });
        nsCreated = normalizeRecordOutcome(ns.data);
        const act = await rest('PATCH', fixturePath, { active: true }, { etag: ns.etag });
        zoneActivated = normalizeZoneOutcome(act.data);
        const a = await rest('POST', `${fixturePath}/records`, {
          name: hostOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.71', active: true,
        }, { etag: act.etag, expected: 201 });
        aCreated = normalizeRecordOutcome(a.data);
        const txt = await rest('POST', `${fixturePath}/records`, {
          name: txtOwner, rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: 'ver002=ok', active: true,
        }, { etag: a.etag, expected: 201 });
        txtCreated = normalizeRecordOutcome(txt.data);
        await waitForAddress(hostOwner, '192.0.2.71');
        aRead = normalizeRecordOutcome((await rest('GET', `${fixturePath}/records/${a.data.id}`)).data);
        const upd = await rest('PUT', `${fixturePath}/records/${a.data.id}`, { ttl: 600, rdata: '192.0.2.72' }, { etag: txt.etag });
        aUpdated = normalizeRecordOutcome(upd.data);
        await waitForAddress(hostOwner, '192.0.2.72');
        const deact = await rest('PUT', `${fixturePath}/records/${a.data.id}`, { active: false }, { etag: upd.etag });
        aDeactivated = normalizeRecordOutcome(deact.data);
        await waitForNoAddress(hostOwner, '192.0.2.72');
        const react = await rest('PUT', `${fixturePath}/records/${a.data.id}`, { active: true }, { etag: deact.etag });
        aReactivated = normalizeRecordOutcome(react.data);
        await waitForAddress(hostOwner, '192.0.2.72');
        const invalid = await rest('POST', `${fixturePath}/records`, {
          name: outsideOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.73', active: true,
        }, { etag: react.etag, expected: 400 });
        invalidRecordErr = normalizeRestError(invalid);
        const delA = await rest('DELETE', `${fixturePath}/records/${a.data.id}?confirm=${a.data.id}`, undefined, { etag: react.etag, expected: 204 });
        const delTxt = await rest('DELETE', `${fixturePath}/records/${txt.data.id}?confirm=${txt.data.id}`, undefined, { etag: delA.etag, expected: 204 });
        await rest('DELETE', `${fixturePath}?confirm=${fixtureSeg}`, undefined, { etag: delTxt.etag, expected: 204 });
        created = false;
      } else if (surface === 'cli') {
        const z = cli(['zones', 'create', fixtureZone, '--mname', mname, '--rname', rname]);
        created = true;
        zoneCreatedRes = normalizeZoneOutcome(z);
        const refused = cliRaw(['zones', 'update', fixtureZone, '--active', 'true']);
        assert.notEqual(refused.status, 0, 'CLI activation without apex NS must fail');
        refusedActivateErr = normalizeTextApiError(`${refused.stderr}\n${refused.stdout}`);
        const ns = cli(['records', 'create', fixtureZone, '--name', fixtureZone, '--type', 'NS', '--rdata', mname, '--ttl', '300']);
        nsCreated = normalizeRecordOutcome(ns);
        const act = cli(['zones', 'update', fixtureZone, '--active', 'true']);
        zoneActivated = normalizeZoneOutcome(act);
        const a = cli(['records', 'create', fixtureZone, '--name', hostOwner, '--type', 'A', '--rdata', '192.0.2.71', '--ttl', '300']);
        aCreated = normalizeRecordOutcome(a);
        const txt = cli(['records', 'create', fixtureZone, '--name', txtOwner, '--type', 'TXT', '--rdata', 'ver002=ok', '--ttl', '300']);
        txtCreated = normalizeRecordOutcome(txt);
        await waitForAddress(hostOwner, '192.0.2.71');
        aRead = normalizeRecordOutcome(cli(['records', 'get', fixtureZone, String(a.id)]));
        const upd = cli(['records', 'update', fixtureZone, String(a.id), '--ttl', '600', '--rdata', '192.0.2.72']);
        aUpdated = normalizeRecordOutcome(upd);
        await waitForAddress(hostOwner, '192.0.2.72');
        const deact = cli(['records', 'update', fixtureZone, String(a.id), '--active', 'false']);
        aDeactivated = normalizeRecordOutcome(deact);
        await waitForNoAddress(hostOwner, '192.0.2.72');
        const react = cli(['records', 'update', fixtureZone, String(a.id), '--active', 'true']);
        aReactivated = normalizeRecordOutcome(react);
        await waitForAddress(hostOwner, '192.0.2.72');
        const invalid = cliRaw(['records', 'create', fixtureZone, '--name', outsideOwner, '--type', 'A', '--rdata', '192.0.2.73', '--ttl', '300']);
        assert.notEqual(invalid.status, 0, 'CLI out-of-zone record create must fail');
        invalidRecordErr = normalizeTextApiError(`${invalid.stderr}\n${invalid.stdout}`);
        cli(['records', 'delete', fixtureZone, String(a.id), '--yes']);
        cli(['records', 'delete', fixtureZone, String(txt.id), '--yes']);
        cli(['zones', 'delete', fixtureZone, '--yes']);
        created = false;
      } else {
        const z = await mcp.call('dns_create_zone', { name: fixtureZone, soa_mname: mname, soa_rname: rname });
        assert.equal(z.isError, false, z.text);
        created = true;
        zoneCreatedRes = normalizeZoneOutcome(z.value);
        const refused = await mcp.call('dns_update_zone', { name: fixtureZone, if_match: z.value.etag, active: true });
        assert.equal(refused.isError, true, 'MCP activation without apex NS must fail');
        refusedActivateErr = normalizeTextApiError(refused.text);
        const ns = await mcp.call('dns_create_record', {
          zone: fixtureZone, if_match: z.value.etag, name: fixtureZone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: mname, active: true,
        });
        assert.equal(ns.isError, false, ns.text);
        nsCreated = normalizeRecordOutcome(ns.value);
        const act = await mcp.call('dns_update_zone', { name: fixtureZone, if_match: ns.value.etag, active: true });
        assert.equal(act.isError, false, act.text);
        zoneActivated = normalizeZoneOutcome(act.value);
        const a = await mcp.call('dns_create_record', {
          zone: fixtureZone, if_match: act.value.etag, name: hostOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.71', active: true,
        });
        assert.equal(a.isError, false, a.text);
        aCreated = normalizeRecordOutcome(a.value);
        const txt = await mcp.call('dns_create_record', {
          zone: fixtureZone, if_match: a.value.etag, name: txtOwner, rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: 'ver002=ok', active: true,
        });
        assert.equal(txt.isError, false, txt.text);
        txtCreated = normalizeRecordOutcome(txt.value);
        await waitForAddress(hostOwner, '192.0.2.71');
        const readRes = await mcp.call('dns_get_record', { zone: fixtureZone, id: a.value.id });
        assert.equal(readRes.isError, false, readRes.text);
        aRead = normalizeRecordOutcome(readRes.value);
        const upd = await mcp.call('dns_update_record', {
          zone: fixtureZone, id: a.value.id, if_match: txt.value.etag, ttl: 600, rdata: '192.0.2.72',
        });
        assert.equal(upd.isError, false, upd.text);
        aUpdated = normalizeRecordOutcome(upd.value);
        await waitForAddress(hostOwner, '192.0.2.72');
        const deact = await mcp.call('dns_update_record', {
          zone: fixtureZone, id: a.value.id, if_match: upd.value.etag, active: false,
        });
        assert.equal(deact.isError, false, deact.text);
        aDeactivated = normalizeRecordOutcome(deact.value);
        await waitForNoAddress(hostOwner, '192.0.2.72');
        const react = await mcp.call('dns_update_record', {
          zone: fixtureZone, id: a.value.id, if_match: deact.value.etag, active: true,
        });
        assert.equal(react.isError, false, react.text);
        aReactivated = normalizeRecordOutcome(react.value);
        await waitForAddress(hostOwner, '192.0.2.72');
        const invalid = await mcp.call('dns_create_record', {
          zone: fixtureZone, if_match: react.value.etag, name: outsideOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.73', active: true,
        });
        assert.equal(invalid.isError, true, 'MCP out-of-zone record create must fail');
        invalidRecordErr = normalizeTextApiError(invalid.text);
        const delA = await mcp.call('dns_delete_record', {
          zone: fixtureZone, id: a.value.id, confirm_id: a.value.id, if_match: react.value.etag,
        });
        assert.equal(delA.isError, false, delA.text);
        const delTxt = await mcp.call('dns_delete_record', {
          zone: fixtureZone, id: txt.value.id, confirm_id: txt.value.id, if_match: delA.value.etag,
        });
        assert.equal(delTxt.isError, false, delTxt.text);
        const delZ = await mcp.call('dns_delete_zone', {
          name: fixtureZone, confirm_name: fixtureZone, if_match: delTxt.value.etag,
        });
        assert.equal(delZ.isError, false, delZ.text);
        created = false;
      }

      await assertZoneAbsentFromDbAndCatalog(fixtureZone);
      return {
        zoneCreatedRes,
        refusedActivateErr,
        nsCreated,
        zoneActivated,
        aCreated,
        txtCreated,
        aRead,
        aUpdated,
        aDeactivated,
        aReactivated,
        invalidRecordErr,
      };
    } finally {
      if (created) {
        const res = await fetch(`${apiUrl}${fixturePath}`, { headers: { Authorization: `Bearer ${token}` } });
        if (res.ok) {
          await rest('DELETE', `${fixturePath}?confirm=${fixtureSeg}`, undefined, {
            etag: res.headers.get('etag'),
            expected: 204,
          });
        }
        await assertZoneAbsentFromDbAndCatalog(fixtureZone);
      }
    }
  };

  const restTrace = await runSurface('rest');
  const cliTrace = await runSurface('cli');
  const mcpTrace = await runSurface('mcp');
  assert.deepEqual(restTrace.refusedActivateErr, { status: 409, code: 'zone_requires_apex_ns', field: null, hasRequestId: true });
  assert.deepEqual(restTrace.invalidRecordErr, { status: 400, code: 'name_outside_zone', field: 'name', hasRequestId: true });
  assert.deepEqual(cliTrace, restTrace, 'VER-002: CLI normalized trace differs from REST');
  assert.deepEqual(mcpTrace, restTrace, 'VER-002: MCP normalized trace differs from REST');
  pass('VER-002 identical fixture executed through REST, CLI, and MCP yields equivalent normalized zone, record, wire, and structured error outcomes');
}

/**
 * UI-007 and MGMT-023: the zone and record tables read pages from the API with
 * the filters as query parameters. In a zone with more than one page of
 * records, the rows the UI shows (after following "Load more" to the end) must
 * equal, in order, the REST listing for the same parameters.
 */
// RFC 1034 §4.3.2 step 3a: an authoritative answer copies each in-zone CNAME
// and continues at its target; RFC 6604 §3 takes the RCODE from the last name.
async function verifyInZoneCnameChase() {
  const target = `chase-target.${zone}`;
  const hop = `chase-hop.${zone}`;
  const alias = `chase.${zone}`;
  const dangling = `chase-dangling.${zone}`;
  let etag = (await rest('GET', zonePath)).etag;
  const created = [];
  for (const body of [
    { name: target, rtype: 'A', rdata: '192.0.2.88' },
    { name: hop, rtype: 'CNAME', rdata: target },
    { name: alias, rtype: 'CNAME', rdata: hop },
    { name: dangling, rtype: 'CNAME', rdata: `chase-missing.${zone}` },
  ]) {
    const result = await rest('POST', `${zonePath}/records`, { ...body, rclass: 'IN', ttl: 300, active: true }, { etag, expected: 201 });
    etag = result.etag;
    created.push(result.data.id);
  }
  const expected = [
    { owner: alias, type: 5, data: encodeDnsName(hop) },
    { owner: hop, type: 5, data: encodeDnsName(target) },
    { owner: target, type: 1, data: Buffer.from([192, 0, 2, 88]) },
  ];
  const show = records => records.map(record => `${record.owner}/${record.type}:${record.data.toString('hex')}`).join(', ');
  const chainMatches = records => records.length === expected.length
    && records.every((record, index) => record.owner === expected[index].owner && record.type === expected[index].type && record.data.equals(expected[index].data));
  let answers = [];
  const deadline = Date.now() + 9000;
  while (Date.now() < deadline) {
    answers = await dnsRecord(alias, 1);
    if (chainMatches(answers)) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(chainMatches(answers), `in-zone CNAME chain was not followed on the wire: ${show(answers)}`);
  assert.equal(answers.authoritative, true);
  pass('authoritative A query follows a two-hop in-zone CNAME chain on the wire: CNAME, CNAME, then the target A with exact RDATA');

  // The dangling CNAME was written after the chain, so its catalog update can
  // still be pending: until then the name itself is NXDOMAIN, without a CNAME.
  let negative = [];
  const negativeDeadline = Date.now() + 9000;
  while (Date.now() < negativeDeadline) {
    negative = await dnsRecord(dangling, 1, { allowNonAuthoritative: true });
    if (negative.length > 0) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(negative.authoritative, true, 'a chain ending in this zone stays authoritative');
  assert.equal(negative.rcode, 3, 'a chain ending at a missing in-zone name must be NXDOMAIN (RFC 6604)');
  assert.equal(negative.length, 1);
  assert.ok(negative[0].type === 5 && negative[0].data.equals(encodeDnsName(`chase-missing.${zone}`)), show(negative));
  pass('a CNAME chain ending at a missing in-zone name returns the CNAME with RCODE NXDOMAIN and AA on the wire');

  for (const id of created.reverse()) {
    etag = (await rest('DELETE', `${zonePath}/records/${id}?confirm=${id}`, undefined, { etag, expected: 204 })).etag;
  }
  // REST writes advance the zone ETag behind the UI's cache.
  await page.reload({ waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: zone }).waitFor();
}

// RFC 6672 §3.2 step C: a name below a DNAME owner is answered with the
// DNAME, a CNAME synthesized with the DNAME TTL (§3.1) and, for an in-zone
// target, the lookup restarted at the substituted name. §2.4: no data may
// exist below a DNAME owner, so the API refuses it with dname_conflict.
async function verifyDnameSubstitution() {
  const owner = `dname-sub.${zone}`;
  const target = `dname-target.${zone}`;
  let etag = (await rest('GET', zonePath)).etag;
  const created = [];
  for (const body of [
    { name: `www.${target}`, rtype: 'A', ttl: 300, rdata: '192.0.2.89' },
    { name: owner, rtype: 'DNAME', ttl: 600, rdata: target },
  ]) {
    const result = await rest('POST', `${zonePath}/records`, { ...body, rclass: 'IN', active: true }, { etag, expected: 201 });
    etag = result.etag;
    created.push(result.data.id);
  }
  const expected = [
    { owner, type: 39, ttl: 600, data: encodeDnsName(target) },
    { owner: `www.${owner}`, type: 5, ttl: 600, data: encodeDnsName(`www.${target}`) },
    { owner: `www.${target}`, type: 1, ttl: 300, data: Buffer.from([192, 0, 2, 89]) },
  ];
  const show = records => records.map(record => `${record.owner}/${record.type}/${record.ttl}:${record.data.toString('hex')}`).join(', ');
  const matches = records => records.length === expected.length
    && records.every((record, index) => record.owner === expected[index].owner && record.type === expected[index].type
      && record.ttl === expected[index].ttl && record.data.equals(expected[index].data));
  let answers = [];
  const deadline = Date.now() + 9000;
  while (Date.now() < deadline) {
    answers = await dnsRecord(`www.${owner}`, 1, { allowNonAuthoritative: true });
    if (matches(answers)) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(matches(answers), `DNAME substitution was not applied on the wire: ${show(answers)}`);
  assert.equal(answers.authoritative, true, 'a DNAME substitution answer is authoritative');
  assert.equal(answers.rcode, 0, 'an in-zone DNAME chain ending at an A RRset is NOERROR');
  pass('AUTH-001 DNAME substitution on the wire: a name below the DNAME owner gets the DNAME, a CNAME synthesized with the DNAME TTL, then the in-zone target A, with AA and NOERROR');

  const below = await fetch(`${apiUrl}${zonePath}/records`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, Accept: 'application/json', 'Content-Type': 'application/json', 'If-Match': etag },
    body: JSON.stringify({ name: `x.${owner}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.90', active: true }),
  });
  const belowBody = await below.json();
  assert.equal(below.status, 409, `data below a DNAME owner must be refused: ${JSON.stringify(belowBody)}`);
  assert.equal(belowBody.code, 'dname_conflict', JSON.stringify(belowBody));
  assert.equal(belowBody.field, 'name', JSON.stringify(belowBody));
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === `x.${owner}`), false);
  pass('AUTH-001 DNAME owner data below it is refused by the API with 409 dname_conflict and nothing is written');

  for (const id of created.reverse()) {
    etag = (await rest('DELETE', `${zonePath}/records/${id}?confirm=${id}`, undefined, { etag, expected: 204 })).etag;
  }
  await page.reload({ waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: zone }).waitFor();
}

async function verifyServerTables() {
  const tablesZone = `tables-${Math.random().toString(16).slice(2, 10)}.test.`;
  const tablesPath = `/api/v1/zones/${encodeURIComponent(tablesZone.slice(0, -1))}`;
  const sortTag = `zsort-${Math.random().toString(16).slice(2, 10)}`;
  const sortZones = [];
  const listRequests = [];
  const onRequest = request => {
    const url = new URL(request.url());
    if (request.method() === 'GET' && (url.pathname === `${tablesPath}/records` || url.pathname === '/api/v1/zones')) {
      listRequests.push({ path: url.pathname, params: Object.fromEntries(url.searchParams) });
    }
  };
  let etag = (await rest('POST', '/api/v1/zones', {
    name: tablesZone, soa_mname: `ns1.${tablesZone}`, soa_rname: `hostmaster.${tablesZone}`,
  }, { expected: 201 })).etag;
  page.on('request', onRequest);
  try {
    // TTLs and states vary so that every sort key orders the rows differently,
    // with ties on the first key broken by the later ones.
    const specs = [{ name: tablesZone, rtype: 'NS', rdata: `ns1.${tablesZone}`, active: true, ttl: 3600 }];
    for (let index = 0; index < 120; index += 1) {
      specs.push({ name: `host-${String(index).padStart(3, '0')}.${tablesZone}`, rtype: 'A', rdata: `192.0.2.${index}`, active: index % 3 !== 0, ttl: [300, 60, 3600, 900][index % 4] });
    }
    for (let index = 0; index < 12; index += 1) {
      specs.push({ name: `Mail-${index}.${tablesZone}`, rtype: 'TXT', rdata: `"v=Mixed${index} MAILBOX"`, active: index % 2 === 0, ttl: index % 3 === 0 ? 60 : 300 });
    }
    specs.push({ name: `mx.${tablesZone}`, rtype: 'MX', rdata: `10 mail-0.${tablesZone}`, active: true, ttl: 300 });
    for (const spec of specs) {
      etag = (await rest('POST', `${tablesPath}/records`, { ...spec, rclass: 'IN' }, { etag, expected: 201 })).etag;
    }
    const allRecords = await restList(`${tablesPath}/records`);
    assert.equal(allRecords.length, specs.length);
    assert.ok(allRecords.length > 100, 'the paging fixture must not fit in one page');

    const shownIds = () => page.locator('tr[data-record-id]').evaluateAll(rows => rows.map(row => Number(row.getAttribute('data-record-id'))));
    const tableIdle = () => page.waitForFunction(() => !document.querySelector('[aria-busy="true"]'));
    const loadMore = page.getByRole('button', { name: 'Load more records', exact: true });
    // The table's own pages (limit 100); the draft checklist's apex NS listing uses limit 1000.
    const recordRequests = () => listRequests.filter(request => request.path === `${tablesPath}/records` && request.params.limit === '100');
    const withoutCursor = params => Object.fromEntries(Object.entries(params).filter(([key]) => key !== 'cursor'));
    const sameParams = (left, right) => JSON.stringify(Object.entries(left).sort()) === JSON.stringify(Object.entries(right).sort());
    const responseFor = (path, expected) => page.waitForResponse(response => {
      const url = new URL(response.url());
      return url.pathname === path && !url.searchParams.has('cursor') && sameParams(Object.fromEntries(url.searchParams), expected);
    });
    async function loadEveryPage() {
      while (await loadMore.count() > 0) {
        const before = (await shownIds()).length;
        await Promise.all([
          page.waitForResponse(response => new URL(response.url()).pathname === `${tablesPath}/records` && new URL(response.url()).searchParams.has('cursor')),
          loadMore.click(),
        ]);
        await page.waitForFunction(count => document.querySelectorAll('tr[data-record-id]').length > count, before);
        await tableIdle();
      }
    }

    // Unfiltered: the first page, then "Load more" until the server has no next page.
    await page.goto(`${uiUrl}/zones/${encodeURIComponent(tablesZone)}`, { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: tablesZone }).waitFor();
    await page.locator('tr[data-record-id]').first().waitFor();
    await tableIdle();
    assert.equal((await shownIds()).length, 100, 'the first page must hold exactly 100 rows');
    assert.match(await page.locator('[data-list-count]').textContent(), /^Showing 100 loaded; more are available$/);
    // By default the name column is the only one marked sorted; the sortable headers are exactly the API sort keys.
    assert.equal(await page.getByRole('table').locator('th[aria-sort]').count(), 1);
    assert.equal(await page.getByRole('table').locator('th[aria-sort="ascending"] button').getAttribute('data-sort-key'), 'name');
    assert.deepEqual(await page.getByRole('table').locator('thead button').evaluateAll(buttons => buttons.map(button => button.getAttribute('data-sort-key'))), ['name', 'type', 'ttl', 'active']);
    await loadEveryPage();
    assert.equal(await loadMore.count(), 0);
    assert.deepEqual(await shownIds(), allRecords.map(record => record.id), 'the UI rows differ from the REST listing followed by cursors');
    const unfiltered = recordRequests();
    assert.deepEqual(unfiltered[0].params, { limit: '100' });
    assert.ok(unfiltered.length >= 2 && unfiltered.slice(1).every(request => request.params.cursor && request.params.limit === '100'),
      `Load more did not send the cursor: ${JSON.stringify(unfiltered)}`);
    assert.match(await page.locator('[data-list-count]').textContent(), /; end of the list$/);

    // UX-03: after Load more, editing a record from the second page reads the listing again from page 1 with fresh
    // cursors (never one issued before the write), as deep as it was: same rows, the edited one with its new value,
    // focus back on its Edit button, and the scroll position kept.
    const edited = allRecords.find(record => record.name === `host-110.${tablesZone}`);
    assert.ok(allRecords.findIndex(record => record.id === edited.id) >= 100, 'the edited record must come from the second page');
    const rowsBeforeEdit = await shownIds();
    const cursorsBeforeEdit = new Set(listRequests.filter(request => request.path === `${tablesPath}/records`).map(request => request.params.cursor).filter(Boolean));
    const editButton = page.getByRole('button', { name: `Edit host-110.${tablesZone} A`, exact: true });
    await editButton.scrollIntoViewIfNeeded();
    const scrollBeforeEdit = await page.evaluate(() => document.scrollingElement.scrollTop);
    const requestsBeforeEdit = recordRequests().length;
    await editButton.click();
    const editDialog = page.getByRole('dialog', { name: 'Edit record' });
    await editDialog.getByLabel('TTL (seconds)').fill('1234');
    await Promise.all([
      page.waitForResponse(response => response.request().method() === 'PUT' && new URL(response.url()).pathname === `${tablesPath}/records/${edited.id}`),
      editDialog.getByRole('button', { name: 'Save record' }).click(),
    ]);
    await editDialog.waitFor({ state: 'detached' });
    await page.waitForFunction(id => document.querySelector(`tr[data-record-id="${id}"] [data-col="ttl"]`)?.textContent?.endsWith('1234s'), edited.id);
    await tableIdle();
    assert.deepEqual(await shownIds(), rowsBeforeEdit, 'after the edit the table must hold the same rows as before, in the same order');
    const reread = recordRequests().slice(requestsBeforeEdit);
    assert.deepEqual(reread.map(request => withoutCursor(request.params)), [{ limit: '100' }, { limit: '100' }], `the re-read after the edit: ${JSON.stringify(reread)}`);
    assert.ok(!reread[0].params.cursor && reread[1].params.cursor && !cursorsBeforeEdit.has(reread[1].params.cursor), 'the re-read must start from page 1 and send only a cursor issued after the write');
    assert.equal((await restList(`${tablesPath}/records`)).find(record => record.id === edited.id).ttl, 1234);
    assert.deepEqual(await shownIds(), (await restList(`${tablesPath}/records`)).map(record => record.id), 'the rows after the edit differ from REST');
    await page.waitForFunction(label => document.activeElement?.getAttribute('aria-label') === label, `Edit host-110.${tablesZone} A`);
    const scrollAfterEdit = await page.evaluate(() => document.scrollingElement.scrollTop);
    assert.ok(Math.abs(scrollAfterEdit - scrollBeforeEdit) <= 2, `the scroll position moved from ${scrollBeforeEdit} to ${scrollAfterEdit}`);
    assert.equal(await page.locator('[data-list-restarted]').count(), 0);
    assert.ok(rowsBeforeEdit.length > 100, `the edit must happen after Load more: ${rowsBeforeEdit.length} rows shown`);
    pass(`UI-007 after Load more on a zone with more than 100 records, editing a record from the second page keeps every loaded row in the REST order with the edited one showing its new TTL, reads the listing again from page 1 sending only cursors issued after the write, returns focus to the row's Edit button and keeps the scroll position`);

    // Sorting through the column headers: each click sends exactly the API sort, page 1 first and then with every
    // cursor, and the rows after the last "Load more" equal REST for that sort followed by cursors (limit 50, so
    // REST pages too). The clicks walk every key ascending then descending, and end on the default.
    const recordHeader = key => page.locator(`table[data-records-table] thead button[data-sort-key="${key}"]`);
    const recordOrders = new Set();
    for (const [key, sort] of [['name', '-name'], ['type', 'type'], ['type', '-type'], ['ttl', 'ttl'], ['ttl', '-ttl'], ['active', 'active'], ['active', '-active'], ['name', 'name']]) {
      const expected = sort === 'name' ? { limit: '100' } : { sort, limit: '100' };
      const requestsBefore = recordRequests().length;
      await Promise.all([responseFor(`${tablesPath}/records`, expected), recordHeader(key).click()]);
      await page.locator('tr[data-record-id]').first().waitFor();
      await tableIdle();
      assert.equal((await shownIds()).length, 100, `sort=${sort}: the first page must hold exactly 100 rows`);
      await loadEveryPage();
      const restRows = await restList(`${tablesPath}/records`, sort === 'name' ? {} : { sort }, '50');
      assert.deepEqual(await shownIds(), restRows.map(record => record.id), `UI rows differ from REST for sort=${sort}`);
      recordOrders.add(JSON.stringify(restRows.map(record => record.id)));
      const sortRequests = recordRequests().slice(requestsBefore);
      assert.ok(sortRequests.length >= 2 && sortRequests.every(request => sameParams(withoutCursor(request.params), expected)),
        `sort=${sort}: a page was requested without its sort: ${JSON.stringify(sortRequests)}`);
      assert.ok(sortRequests.slice(1).every(request => request.params.cursor), `sort=${sort}: Load more did not send the cursor`);
      assert.equal(new URL(page.url()).searchParams.get('sort'), sort === 'name' ? null : sort, `the URL does not carry sort=${sort}`);
      const marked = await page.locator('table[data-records-table] th[aria-sort]').evaluateAll(headers => headers.map(header => [header.querySelector('button')?.getAttribute('data-sort-key'), header.getAttribute('aria-sort')]));
      assert.deepEqual(marked, [[key, sort.startsWith('-') ? 'descending' : 'ascending']], `sort=${sort}: aria-sort is not on its column only`);
      assert.match(await page.locator('#records-order').textContent(), new RegExp(`^Sorted ${sort.startsWith('-') ? 'descending' : 'ascending'} by `));
    }
    assert.equal(recordOrders.size, 8, 'two record sorts gave the same order of the fixture');

    // Filter combinations set through the controls: the request, the URL and the rows must match REST.
    const search = page.getByPlaceholder('Search name, type, class, or value…');
    const combinations = [
      { typed: 'MiXeD', expect: { q: 'MiXeD' } },
      { typed: '  HOST-01  ', status: 'true', expect: { q: 'HOST-01', active: 'true' } },
      { type: 'TXT', status: 'false', expect: { type: 'TXT', active: 'false' } },
      { typed: 'Mail', type: 'MX', status: 'true', expect: { q: 'Mail', type: 'MX', active: 'true' } },
      { type: 'A', status: 'false', expect: { type: 'A', active: 'false' } },
    ];
    for (const combination of combinations) {
      if (await page.getByRole('button', { name: 'Clear filters' }).count() > 0) {
        await Promise.all([responseFor(`${tablesPath}/records`, { limit: '100' }), page.getByRole('button', { name: 'Clear filters' }).click()]);
        await tableIdle();
      }
      const expected = { ...combination.expect, limit: '100' };
      const filtered = responseFor(`${tablesPath}/records`, expected);
      const requestsBefore = recordRequests().length;
      if (combination.typed) await search.fill(combination.typed);
      if (combination.type) await page.getByLabel('Type', { exact: true }).selectOption(combination.type);
      if (combination.status) await page.getByLabel('Status', { exact: true }).selectOption(combination.status);
      await filtered;
      await tableIdle();
      await loadEveryPage();
      const restRows = await restList(`${tablesPath}/records`, combination.expect);
      assert.ok(restRows.length > 0, `combination ${JSON.stringify(combination.expect)} must match some rows`);
      assert.deepEqual(await shownIds(), restRows.map(record => record.id), `UI rows differ from REST for ${JSON.stringify(combination.expect)}`);
      // Every "Load more" of this listing sent exactly its filters with the cursor.
      const cursorRequests = recordRequests().slice(requestsBefore).filter(request => request.params.cursor);
      assert.ok(cursorRequests.every(request => sameParams(withoutCursor(request.params), expected)),
        `a cursor was sent without the filters of its listing: ${JSON.stringify(cursorRequests)}`);
      assert.ok(sameParams(Object.fromEntries(new URL(page.url()).searchParams), combination.expect), `the URL does not carry the filters: ${page.url()}`);
    }
    // UX-27: the record table offers no class filter (managed zones are IN only).
    assert.equal(await page.locator('#record-class-filter').count(), 0);

    // A reload keeps the filters from the URL and shows the same rows.
    const beforeReload = await shownIds();
    await page.reload({ waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: tablesZone }).waitFor();
    await page.locator('tr[data-record-id]').first().waitFor();
    await tableIdle();
    assert.deepEqual(await shownIds(), beforeReload, 'a reload lost the filters or changed the rows');
    assert.equal(await page.getByLabel('Type', { exact: true }).inputValue(), 'A');
    assert.equal(await page.getByLabel('Status', { exact: true }).inputValue(), 'false');

    // A search the API rejects is shown next to the search box, worded by the API's code and params (UI-005, MGMT-025).
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await tableIdle();
    const rejected = (await rest('GET', `${tablesPath}/records?q=${encodeURIComponent('café')}`, undefined, { expected: 400 })).data;
    assert.equal(rejected.field, 'q');
    assert.equal(rejected.code, 'invalid_search');
    await search.fill('café');
    const searchError = page.locator('#record-search-error');
    await searchError.waitFor();
    assert.equal(await searchError.textContent(), `Search text must be printable ASCII, at most ${rejected.params.max_length} characters.`);
    assert.equal(await search.getAttribute('aria-invalid'), 'true');
    assert.equal(await search.getAttribute('aria-describedby'), 'record-search-error');
    await search.fill('');
    await page.locator('tr[data-record-id]').first().waitFor();

    // Zones: a mixed-case search and the status filter, compared with REST for the same parameters.
    await page.getByRole('link', { name: 'All zones' }).click();
    await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
    await page.locator('tr[data-zone-name]').first().waitFor();
    const zoneSearch = tablesZone.slice(0, 14).toUpperCase();
    for (const filters of [{ q: zoneSearch }, { q: zoneSearch, active: 'false' }, { active: 'true' }]) {
      const expected = { ...filters, limit: '100' };
      const response = responseFor('/api/v1/zones', expected);
      if (await page.getByRole('button', { name: 'Clear filters' }).count() > 0) await page.getByRole('button', { name: 'Clear filters' }).click();
      if (filters.q) await page.getByPlaceholder('Search zones…').fill(filters.q);
      if (filters.active) await page.getByLabel('Status', { exact: true }).selectOption(filters.active);
      await response;
      await tableIdle();
      while (await page.getByRole('button', { name: 'Load more zones', exact: true }).count() > 0) {
        const before = await page.locator('tr[data-zone-name]').count();
        await page.getByRole('button', { name: 'Load more zones', exact: true }).click();
        await page.waitForFunction(count => document.querySelectorAll('tr[data-zone-name]').length > count, before);
        await tableIdle();
      }
      const restZones = (await restList('/api/v1/zones', filters)).map(item => item.name);
      const shownZones = await page.locator('tr[data-zone-name]').evaluateAll(rows => rows.map(row => row.getAttribute('data-zone-name')));
      assert.deepEqual(shownZones, restZones, `UI zones differ from REST for ${JSON.stringify(filters)}`);
      if (filters.q) assert.ok(restZones.includes(tablesZone), 'the mixed-case zone search must find the fixture zone');
    }
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await tableIdle();

    // Zones: the name and status headers on a list kept small by a search. "_" and "0" order differently in ICU
    // collations than bytewise; two of the active zones tie on status and are ordered by name.
    for (const [prefix, active] of [['0', true], ['_', true], ['a', false], ['b', false], ['c', true]]) {
      const name = `${prefix}${sortTag}.test.`;
      const path = `/api/v1/zones/${encodeURIComponent(name.slice(0, -1))}`;
      let zoneEtag = (await rest('POST', '/api/v1/zones', { name, soa_mname: `ns1.${name}`, soa_rname: `hostmaster.${name}` }, { expected: 201 })).etag;
      sortZones.push(path);
      if (active) {
        zoneEtag = (await rest('POST', `${path}/records`, { name, rtype: 'NS', rclass: 'IN', ttl: 3600, rdata: 'ns1.example.net.', active: true }, { etag: zoneEtag, expected: 201 })).etag;
        await rest('PATCH', path, { active: true }, { etag: zoneEtag });
      }
    }
    await Promise.all([responseFor('/api/v1/zones', { q: sortTag, limit: '100' }), page.getByPlaceholder('Search zones…').fill(sortTag)]);
    await tableIdle();
    const zoneHeader = key => page.locator(`table[data-zones-table] thead button[data-sort-key="${key}"]`);
    const zoneOrders = new Set();
    for (const [key, sort] of [['name', '-name'], ['active', 'active'], ['active', '-active'], ['name', 'name']]) {
      const expected = sort === 'name' ? { q: sortTag, limit: '100' } : { q: sortTag, sort, limit: '100' };
      await Promise.all([responseFor('/api/v1/zones', expected), zoneHeader(key).click()]);
      await page.locator('tr[data-zone-name]').first().waitFor();
      await tableIdle();
      const restZones = (await restList('/api/v1/zones', sort === 'name' ? { q: sortTag } : { q: sortTag, sort }, '2')).map(item => item.name);
      assert.equal(restZones.length, 5);
      const shownZones = await page.locator('tr[data-zone-name]').evaluateAll(rows => rows.map(row => row.getAttribute('data-zone-name')));
      assert.deepEqual(shownZones, restZones, `UI zones differ from REST for sort=${sort}`);
      zoneOrders.add(JSON.stringify(restZones));
      assert.equal(new URL(page.url()).searchParams.get('sort'), sort === 'name' ? null : sort, `the zones URL does not carry sort=${sort}`);
      const marked = await page.locator('table[data-zones-table] th[aria-sort]').evaluateAll(headers => headers.map(header => [header.querySelector('button')?.getAttribute('data-sort-key'), header.getAttribute('aria-sort')]));
      assert.deepEqual(marked, [[key, sort.startsWith('-') ? 'descending' : 'ascending']], `zones sort=${sort}: aria-sort is not on its column only`);
    }
    assert.equal(zoneOrders.size, 4, 'two zone sorts gave the same order');
    await page.getByRole('button', { name: 'Clear filters' }).click();
    await tableIdle();
    pass('UI-007 sort for every record sort (name, type, TTL and status, each ascending and descending) on a zone with more than 100 records, a header click sends exactly the API sort with the first page and with every Load more cursor, marks only that column with aria-sort, keeps the sort in the URL, and shows exactly the rows REST returns for that sort followed by cursors, in the same order; the zone table does the same for name and status on a searched list');
    pass('UI-007 the record table of a zone with more than 100 records shows the first 100 rows, Load more appends the next page with its cursor until the button disappears, by default only the name column is marked sorted, and the rows shown equal in order the REST listing followed by cursors');
    pass('MGMT-023 for record filter combinations of a mixed-case search, type and status, and for zone search and status, the UI sends exactly the API parameters, sends the filters again with every cursor, keeps them in the URL across a reload, and shows exactly the rows REST returns for them in the same order; a search the API rejects is shown next to the search box with the API message');
  } finally {
    page.off('request', onRequest);
    for (const path of [tablesPath, ...sortZones]) {
      const current = await fetch(`${apiUrl}${path}`, { headers: { Authorization: `Bearer ${token}` } });
      const targetZone = decodeURIComponent(path.replace('/api/v1/zones/', ''));
      if (current.ok) await rest('DELETE', `${path}?confirm=${encodeURIComponent(targetZone)}`, undefined, { etag: current.headers.get('etag'), expected: 204 });
    }
  }
}

/**
 * UI-008: the demo built into the shipped UI answers from its bundled fixture
 * only. Walking the zones list, a zone that holds every record type of the UI
 * catalog (through every "Load more" page), and the status page must send no
 * request to the API, and every page must carry the "Demo data" notice.
 */
/**
 * UI-007 import preview: a document of more than 100 records, previewed in
 * create mode, is shown 100 rows at a time with Load more; for search, type,
 * status and sort combinations the rows shown equal, in order, what the
 * server's record listing returns for the same parameters once the same
 * document is applied. The preview is filtered in the browser, so this holds
 * only if the browser uses the server's semantics.
 */
async function verifyImportPreviewTable() {
  const importZone = `imp-${Math.random().toString(16).slice(2, 10)}.test.`;
  const importPath = `/api/v1/zones/${encodeURIComponent(importZone.slice(0, -1))}`;
  const records = [{ name: importZone, rtype: 'NS', rclass: 'IN', ttl: 3600, rdata: `ns1.${importZone}`, active: true }];
  for (let index = 0; index < 120; index += 1) {
    records.push({ name: `host-${String(index).padStart(3, '0')}.${importZone}`, rtype: 'A', rclass: 'IN', ttl: [300, 60, 3600, 900][index % 4], rdata: `192.0.2.${index}`, active: index % 3 !== 0 });
  }
  for (let index = 0; index < 12; index += 1) {
    records.push({ name: `Mail-${index}.${importZone}`, rtype: 'TXT', rclass: 'IN', ttl: index % 3 === 0 ? 60 : 300, rdata: `"v=Mixed${index} MAILBOX"`, active: index % 2 === 0 });
  }
  records.push({ name: `mx.${importZone}`, rtype: 'MX', rclass: 'IN', ttl: 300, rdata: `10 mail-0.${importZone}`, active: true });
  const document = {
    format: 'secure-dns-manager.zone-export', version: 1, exported_at: '2026-11-06T12:00:00.000000Z',
    zone: { name: importZone, active: false, soa: { mname: `ns1.${importZone}`, rname: `hostmaster.${importZone}`, serial: 1, refresh: 3600, retry: 900, expire: 604800, minimum: 300, ttl: 3600 } },
    records,
  };
  const tuple = record => [record.name, record.rtype, record.rdata, record.ttl, record.active].join('|');
  const shownRows = () => page.locator('table[data-preview-table] tbody tr').evaluateAll(rows => rows.map(row => row.getAttribute('data-preview-position')));
  const loadMore = page.getByRole('button', { name: 'Load more changes', exact: true });
  let created = false;
  try {
    await page.goto(`${uiUrl}/import`, { waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: 'Import zone', level: 1 }).waitFor();
    await page.locator('input[type="file"]').setInputFiles({ name: 'import.json', mimeType: 'application/json', buffer: Buffer.from(JSON.stringify(document)) });
    const [validated] = await Promise.all([
      page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/imports/validate'),
      page.getByRole('button', { name: 'Validate and preview' }).click(),
    ]);
    const preview = await validated.json();
    assert.equal(preview.record_changes.length, records.length);
    await page.locator('table[data-preview-table] tbody tr').first().waitFor();
    assert.equal((await shownRows()).length, 100, 'the preview must show 100 rows at a time');
    const positionTuple = position => tuple(preview.record_changes[Number(position)].after);
    const combinations = [
      {},
      { q: 'MiXeD' },
      { q: '  HOST-01  ', active: 'true' },
      { type: 'TXT', active: 'false' },
      { type: 'A', sort: '-ttl' },
      { sort: 'active' },
      { q: 'mail', sort: '-name' },
      { sort: 'type' },
    ];
    const shown = [];
    for (const combination of combinations) {
      if (await page.getByRole('button', { name: 'Clear filters' }).count() > 0) await page.getByRole('button', { name: 'Clear filters' }).click();
      await page.getByPlaceholder('Search name, type, class, or value…').fill(combination.q ?? '');
      await page.locator('#preview-type-filter').selectOption(combination.type ?? '');
      await page.locator('#preview-status-filter').selectOption(combination.active ?? '');
      const wanted = combination.sort ?? 'name';
      for (let click = 0; click < 2; click += 1) {
        const marked = await page.locator('table[data-preview-table] th[aria-sort]').evaluate(header => `${header.getAttribute('aria-sort') === 'descending' ? '-' : ''}${header.querySelector('button').getAttribute('data-sort-key')}`).catch(() => null);
        if (marked === wanted) break;
        await page.locator(`table[data-preview-table] thead button[data-sort-key="${wanted.replace(/^-/, '')}"]`).click();
      }
      const first = await shownRows();
      assert.ok(first.length <= 100, `${JSON.stringify(combination)}: more than 100 rows before Load more`);
      while (await loadMore.count() > 0) {
        const before = (await shownRows()).length;
        await loadMore.click();
        await page.waitForFunction(count => document.querySelectorAll('table[data-preview-table] tbody tr').length > count, before);
      }
      shown.push({ combination, rows: (await shownRows()).map(positionTuple) });
    }
    // The same document applied, then each combination read back through the server's own listing.
    const headers = { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'X-Import-Plan': preview.plan_hash, 'X-Import-Preview-Id': preview.preview_id, 'If-None-Match': '*' };
    const applied = await fetch(`${apiUrl}/api/v1/imports?mode=create`, { method: 'POST', headers, body: JSON.stringify(document) });
    assert.equal(applied.status, 201, `applying the import failed: ${applied.status} ${await applied.text()}`);
    created = true;
    for (const { combination, rows } of shown) {
      const params = Object.fromEntries(Object.entries({ q: combination.q?.trim(), type: combination.type, active: combination.active, sort: combination.sort }).filter(([, value]) => value));
      const server = (await restList(`${importPath}/records`, params, '50')).map(tuple);
      assert.ok(server.length > 0, `${JSON.stringify(combination)} must match some records`);
      assert.deepEqual(rows, server, `the preview rows differ from the server listing for ${JSON.stringify(combination)}`);
    }
    pass('UI-007 import preview of a document with more than 100 records shows 100 rows at a time with Load more, and for a mixed-case search, type, status and every sort direction tried shows exactly the rows, in the same order, that the server lists for the same parameters once the document is applied');
  } finally {
    const current = await fetch(`${apiUrl}${importPath}`, { headers: { Authorization: `Bearer ${token}` } });
    if (created && current.ok) await rest('DELETE', `${importPath}?confirm=${encodeURIComponent(importZone.slice(0, -1))}`, undefined, { etag: current.headers.get('etag'), expected: 204 });
  }
}

async function verifyDemoWalk() {
  const demoFixture = JSON.parse(readFileSync(new URL('../src/lib/demo-fixture.json', import.meta.url), 'utf8'));
  const demoZone = 'example.com.';
  const demoBrowser = await chromium.launch({ headless: true });
  try {
    const demoPage = await demoBrowser.newPage({ viewport: { width: 1440, height: 1000 } });
    demoPage.setDefaultTimeout(10000);
    const apiRequests = [];
    const demoErrors = [];
    demoPage.on('request', request => {
      if (new URL(request.url()).pathname.startsWith('/api/')) apiRequests.push(`${request.method()} ${request.url()}`);
    });
    demoPage.on('pageerror', error => demoErrors.push(error.message));
    await demoPage.addInitScript(() => localStorage.setItem('rdns_locale', 'en'));
    await demoPage.goto(uiUrl, { waitUntil: 'networkidle' });
    // The sign-in page asks once how a person can sign in (SEC-015); from the demo on, nothing is asked.
    assert.deepEqual(apiRequests.splice(0), [`GET ${new URL('/api/v1/auth/methods', uiUrl)}`], 'the sign-in page sent other requests to the API');
    await demoPage.getByRole('button', { name: 'Explore the demo' }).click();

    const assertDemoNotice = async where => {
      const notice = demoPage.locator('main [data-demo-banner]');
      await notice.waitFor({ state: 'visible' });
      const text = (await notice.textContent()) ?? '';
      assert.match(text, /Demo data/, `${where}: the demo notice does not say Demo data`);
      assert.match(text, /not read from a server/, `${where}: the demo notice does not say the data is not live`);
    };

    await demoPage.getByRole('heading', { name: 'DNS zones', level: 1 }).waitFor();
    await demoPage.locator(`[data-zone-name="${demoZone}"]`).waitFor();
    await assertDemoNotice('zones list');
    assert.equal(await demoPage.locator('[data-zone-name]').count(), demoFixture.zones.length, 'the demo zones list does not show every demo zone');
    assert.equal(await demoPage.getByRole('button', { name: 'New zone' }).count(), 0, 'the demo offers a zone write');

    await demoPage.getByRole('link', { name: demoZone, exact: true }).click();
    await demoPage.getByRole('heading', { name: demoZone, level: 1 }).waitFor();
    const rows = demoPage.locator('[data-records-table] tbody tr');
    await rows.first().waitFor();
    await assertDemoNotice('zone detail');
    const loadMore = demoPage.getByRole('button', { name: 'Load more records' });
    for (let pages = 1; await loadMore.count() > 0; pages += 1) {
      assert.ok(pages < 50, 'the demo zone never reached its last page');
      const before = await rows.count();
      await loadMore.click();
      await demoPage.waitForFunction(count => document.querySelectorAll('[data-records-table] tbody tr').length > count, before);
    }
    const expectedRecords = demoFixture.records.filter(record => record.zone === demoZone).length;
    assert.equal(await rows.count(), expectedRecords, 'the demo zone does not show every fixture record');
    const shownTypes = new Set(await rows.evaluateAll(items => items.map(row => row.querySelector('td')?.textContent?.trim())));
    const missingTypes = [...advertisedRrtypeNames].filter(type => !shownTypes.has(type));
    assert.deepEqual(missingTypes, [], 'the demo zone does not show every record type of the UI catalog');
    assert.equal(await demoPage.getByRole('button', { name: /^(Edit|Delete|New record|Edit SOA|Deactivate zone|Activate zone|Export zone)\b/ }).count(), 0,
      'the demo offers a record or zone write');

    await demoPage.getByRole('link', { name: 'Server status', exact: true }).click();
    await demoPage.getByRole('heading', { name: 'Server status', level: 1 }).waitFor();
    await demoPage.locator('[data-capability="server_version"] dd').waitFor();
    assert.equal(await demoPage.locator('[data-capability="server_version"] dd').textContent(), 'demo');
    await assertDemoNotice('status page');

    await demoPage.waitForTimeout(500);
    assert.deepEqual(apiRequests, [], `the demo sent requests to the API: ${apiRequests.join('; ')}`);
    assert.deepEqual(demoErrors, [], `the demo raised browser errors: ${demoErrors.join('; ')}`);
  } finally {
    await demoBrowser.close();
  }
}

const mcp = startMcp();
let browser;
let page;
let mainFailed = false;
const browserErrors = [];
const browserApiFailures = [];

try {
  await verifyDemoWalk();
  pass('UI-008 the demo walks the zones list, a zone showing every UI catalog record type across Load more, and the status page under a visible Demo data notice, with no request to the API');

  for (const path of ['/api/v1/capabilities', '/api/v1/health', '/api/v1/zones']) {
    for (const authorization of [undefined, 'Bearer invalid-token', `Basic ${token}`]) {
      const headers = authorization ? { Authorization: authorization } : {};
      const response = await fetch(`${apiUrl}${path}`, { headers });
      assert.equal(response.status, 401, `${path} accepted authorization value ${authorization ? '<provided>' : '<missing>'}`);
      // MGMT-025: the body adds the stable code and the request ID (also in
      // X-Request-Id) and nothing else.
      const { request_id: requestId, ...unauthorized } = await response.json();
      assert.deepEqual(unauthorized, { error: 'unauthorized', code: 'unauthorized' }, 'unauthorized response must not expose details');
      assert.equal(requestId, response.headers.get('x-request-id'), 'the 401 body and header carry one request ID');
    }
  }
  const healthWithoutToken = spawnSync(cliPath, ['--url', apiUrl, 'health'], {
    encoding: 'utf8', env: { ...process.env, RDNS_API_TOKEN: '' }, timeout: 15000,
  });
  assert.notEqual(healthWithoutToken.status, 0, 'rdns-admin health must require a token');
  assert.match(healthWithoutToken.stderr, /set RDNS_API_TOKEN/);
  pass('health and protected routes reject missing, wrong, and non-Bearer credentials uniformly; CLI health requires a token');
  const unauthorizedStats = await fetch(`${apiUrl}/api/v1/runtime/stats`);
  assert.equal(unauthorizedStats.status, 401, 'runtime statistics must require bearer authentication');
  const runtimeStats = await rest('GET', '/api/v1/runtime/stats');
  assert.equal(runtimeStats.data.schema_version, 1);
  assert.ok(Number.isSafeInteger(runtimeStats.data.sampled_at_unix_ms));
  assert.equal(typeof runtimeStats.data.cache.entries, 'number');
  assert.equal(typeof runtimeStats.data.udp.inflight_limit, 'number');
  const cliStats = cli(['stats']);
  assert.deepEqual({ cache: cliStats.cache, udp: cliStats.udp }, { cache: runtimeStats.data.cache, udp: runtimeStats.data.udp });
  pass('authenticated runtime stats schema and counters match between REST and CLI');

  const oversizedName = `oversize-${Math.random().toString(16).slice(2, 8)}.test.`;
  const oversized = await fetch(`${apiUrl}/api/v1/zones`, {
    method: 'POST',
    headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' },
    body: JSON.stringify({
      name: oversizedName,
      soa_mname: `ns1.${oversizedName}`,
      soa_rname: `hostmaster.${oversizedName}`,
      active: false,
      padding: 'x'.repeat(1024 * 1024),
    }),
  });
  assert.equal(oversized.status, 413, 'API must reject a JSON request over the configured body limit');
  // MGMT-025: the body limit answers with the JSON error, not axum's plain text.
  const oversizedBody = await oversized.json();
  assert.equal(oversizedBody.code, 'payload_too_large');
  assert.equal(oversizedBody.params?.max_bytes, 1024 * 1024);
  assert.equal(oversizedBody.request_id, oversized.headers.get('x-request-id'));
  assert.equal((await restList('/api/v1/zones')).some(item => item.name === oversizedName), false);
  pass('API rejects oversized JSON at the 1 MiB request limit without writing a zone');

  const health = await rest('GET', '/api/v1/health');
  assert.equal(health.data.status, 'ok');
  assert.ok(Array.isArray(health.data.warnings));
  const capabilities = await rest('GET', '/api/v1/capabilities');
  assert.equal(capabilities.data.schema_version, 1);
  assert.equal(capabilities.data.api_schema_version, 'v1');
  assert.equal(typeof capabilities.data.server_version, 'string');
  assert.equal(capabilities.data.transports.udp.listener.state, 'enabled');
  assert.equal(capabilities.data.transports.dot.upstream.implementation, 'implemented');
  assert.equal(capabilities.data.transports.dot.upstream.state, 'disabled');
  assert.equal(capabilities.data.transports.doh.listener.implementation, 'implemented');
  assert.equal(capabilities.data.transports.doh.listener.state, 'disabled');
  assert.equal(capabilities.data.transports.doh.upstream.implementation, 'implemented');
  assert.equal(capabilities.data.transports.doh.upstream.state, 'disabled');
  assert.equal(capabilities.data.transports.doq.listener.implementation, 'implemented');
  assert.equal(capabilities.data.transports.doq.listener.state, 'disabled');
  assert.equal(capabilities.data.transports.doq.upstream.implementation, 'implemented');
  assert.equal(capabilities.data.transports.doq.upstream.state, 'disabled');
  const cliCapabilities = cli(['capabilities']);
  assert.deepEqual(cliCapabilities, capabilities.data);
  pass('authenticated REST and CLI capabilities expose the same effective transport states');
  const activeCreate = await rest('POST', '/api/v1/zones', {
    name: zone,
    soa_mname: `ns1.${zone}`,
    soa_rname: `hostmaster.${zone}`,
    active: true,
  }, { expected: 409 });
  assert.match(activeCreate.data.error, /inactive drafts; add an active apex NS record/);
  await rest('GET', zonePath, undefined, { expected: 404 });
  const created = await rest('POST', '/api/v1/zones', {
    name: zone,
    soa_mname: `ns1.${zone}`,
    soa_rname: `hostmaster.${zone}`,
  }, { expected: 201 });
  zoneCreated = true;
  assert.equal(created.data.active, false);
  pass('active zone creation is rejected without persistence; omitted active defaults to an inactive draft');

  const activationWithoutNs = await rest('PATCH', zonePath, { active: true }, {
    etag: created.etag, expected: 409,
  });
  assert.match(activationWithoutNs.data.error, /add at least one active IN NS record at the zone apex/);
  assert.equal((await rest('GET', zonePath)).data.active, false);

  const restZone = (await rest('GET', zonePath)).data;
  const restZoneUpdate = await rest('PATCH', zonePath, { soa_refresh: 1800 }, { etag: restZone.etag });
  assert.equal(restZoneUpdate.data.soa_refresh, 1800);
  assert.equal(restZoneUpdate.data.soa_serial, restZone.soa_serial + 1);
  const restRecord = await rest('POST', `${zonePath}/records`, {
    name: `rest.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.10', active: true,
  }, { etag: restZoneUpdate.etag, expected: 201 });
  const restRecordDetail = await rest('GET', `${zonePath}/records/${restRecord.data.id}`);
  assert.deepEqual(restRecordDetail.data, restRecord.data);
  assert.equal(restRecordDetail.etag, restRecord.etag);
  await rest('GET', `${zonePath}/records/9223372036854775807`, undefined, { expected: 404 });
  await rest('GET', `${zonePath}/records/0`, undefined, { expected: 400 });
  assert.equal(cli(['records', 'get', zone, String(restRecord.data.id)]).id, restRecord.data.id);
  const restRecordUpdate = await rest('PUT', `${zonePath}/records/${restRecord.data.id}`, {
    rdata: '192.0.2.11', active: false,
  }, { etag: restRecord.etag });
  assert.equal(restRecordUpdate.data.rdata, '192.0.2.11');
  assert.equal(restRecordUpdate.data.active, false);
  const restRecordList = (await restList(`${zonePath}/records`));
  assert.equal(restRecordList.find(item => item.id === restRecord.data.id)?.rdata, '192.0.2.11');
  await rest('DELETE', `${zonePath}/records/${restRecord.data.id}?confirm=${restRecord.data.id}`, undefined, { etag: restRecordUpdate.etag, expected: 204 });
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.id === restRecord.data.id), false);
  pass('REST record detail GET returns its zone ETag; CLI get and REST record CRUD/SOA ETag checks pass');

  const cliZones = cli(['zones', 'list', '--all']).items;
  assert.ok(cliZones.some(item => item.name === zone));
  const latestRestZone = (await rest('GET', zonePath)).data;
  assert.equal(cli(['zones', 'get', zone]).etag, latestRestZone.etag);
  const activationTarget = `activation-target.${zone}`;
  const activationSrv = await rest('POST', `${zonePath}/records`, {
    name: `_activation._tcp.${zone}`, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: `10 20 5060 ${activationTarget}`, active: true,
  }, { etag: latestRestZone.etag, expected: 201 });
  const ns = cli(['records', 'create', zone, '--name', zone, '--type', 'NS', '--rdata', `ns1.${zone}`, '--ttl', '300']);
  assert.equal(ns.active, true);
  const invalidActivation = await rest('PATCH', zonePath, { active: true }, {
    etag: (await rest('GET', zonePath)).etag, expected: 409,
  });
  assert.match(invalidActivation.data.error, /in-zone SRV target has no A or AAAA record/);
  assert.equal((await rest('GET', zonePath)).data.active, false);
  const activationTargetA = await rest('POST', `${zonePath}/records`, {
    name: activationTarget, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.24', active: true,
  }, { etag: (await rest('GET', zonePath)).etag, expected: 201 });
  const activated = cli(['zones', 'update', zone, '--active', 'true']);
  assert.equal(activated.active, true);
  const restAfterCli = await rest('GET', zonePath);
  assert.equal(restAfterCli.data.active, true);
  await waitForAddress(activationTarget, '192.0.2.24');
  assert.ok((await dnsRecord(zone, 6)).some(record => record.owner === zone && record.type === 6), 'active zone must serve its synthesized apex SOA');
  assert.ok((await dnsRecord(zone, 2)).some(record => record.owner === zone && record.type === 2), 'active zone must serve its apex NS RRset');
  const recordsAfterCli = (await restList(`${zonePath}/records`));
  assert.ok(recordsAfterCli.some(item => item.rtype === 'NS' && item.name === zone));
  const apexNs = recordsAfterCli.find(item => item.rtype === 'NS' && item.name === zone && item.active);
  assert.ok(apexNs, 'active zone must retain its active apex NS');
  await rest('DELETE', `${zonePath}/records/${apexNs.id}?confirm=${apexNs.id}`, undefined, {
    etag: restAfterCli.etag, expected: 409,
  });
  assert.equal((await rest('GET', `${zonePath}/records/${apexNs.id}`)).data.name, zone);

  const deactivated = await rest('PATCH', zonePath, { active: false }, { etag: restAfterCli.etag });
  assert.equal(deactivated.data.active, false);
  await waitForNoAddress(activationTarget, '192.0.2.24');
  const inactiveSoa = await dnsRecord(zone, 6, { allowNonAuthoritative: true });
  const inactiveNs = await dnsRecord(zone, 2, { allowNonAuthoritative: true });
  assert.equal(inactiveSoa.length, 0, 'inactive zone must not serve its synthesized SOA');
  assert.equal(inactiveSoa.authoritative, false, 'inactive zone must leave the authoritative serving catalog');
  assert.equal(inactiveNs.length, 0, 'inactive zone must not serve its managed apex NS');
  assert.equal(inactiveNs.authoritative, false, 'inactive zone must leave the authoritative serving catalog');
  const retainedRecords = (await restList(`${zonePath}/records`));
  assert.ok(retainedRecords.some(item => item.id === activationTargetA.data.id && item.active), 'deactivation must retain managed records');
  assert.ok(retainedRecords.some(item => item.id === apexNs.id && item.active), 'deactivation must retain apex NS data');
  const reactivated = cli(['zones', 'update', zone, '--active', 'true']);
  assert.equal(reactivated.active, true);
  await waitForAddress(activationTarget, '192.0.2.24');
  assert.ok((await dnsRecord(zone, 2)).some(record => record.owner === zone && record.type === 2), 'reactivated zone must serve its apex NS again');
  pass('zone activation requires apex NS and valid SRV targets; synthesized SOA/NS serve only while active; last NS is protected; deactivation preserves records');

  let srvEtag = (await rest('GET', zonePath)).etag;
  const srvOwner = `_sip._tcp.${zone}`;
  const srvTarget = `sip-target.${zone}`;
  const missingSrvTarget = await rest('POST', `${zonePath}/records`, {
    name: srvOwner, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: `10 20 5060 ${srvTarget}`, active: true,
  }, { etag: srvEtag, expected: 409 });
  assert.match(missingSrvTarget.data.error, /in-zone SRV target has no A or AAAA record/);
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === srvOwner), false);

  const srvTargetA = await rest('POST', `${zonePath}/records`, {
    name: srvTarget, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.25', active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = srvTargetA.etag;
  const srvCreated = await rest('POST', `${zonePath}/records`, {
    name: srvOwner, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: `10 20 5060 ${srvTarget}`, active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = srvCreated.etag;
  const deactivateTarget = await rest('PUT', `${zonePath}/records/${srvTargetA.data.id}`, {
    active: false,
  }, { etag: srvEtag, expected: 409 });
  assert.match(deactivateTarget.data.error, /in-zone SRV target has no A or AAAA record/);
  const deleteTarget = await rest('DELETE', `${zonePath}/records/${srvTargetA.data.id}?confirm=${srvTargetA.data.id}`, undefined, {
    etag: srvEtag, expected: 409,
  });
  assert.match(deleteTarget.data.error, /in-zone SRV target has no A or AAAA record/);

  const aliasTarget = `srv-alias.${zone}`;
  const alias = await rest('POST', `${zonePath}/records`, {
    name: aliasTarget, rtype: 'CNAME', rclass: 'IN', ttl: 300,
    rdata: `outside.example.net.`, active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = alias.etag;
  const aliasSrv = await rest('POST', `${zonePath}/records`, {
    name: `_alias._tcp.${zone}`, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: `10 20 5060 ${aliasTarget}`, active: true,
  }, { etag: srvEtag, expected: 409 });
  assert.match(aliasSrv.data.error, /SRV target is an alias/);

  const externalSrv = await rest('POST', `${zonePath}/records`, {
    name: `_external._tcp.${zone}`, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: '10 20 5060 sip.external.net.', active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = externalSrv.etag;
  const childNs = await rest('POST', `${zonePath}/records`, {
    name: `child.${zone}`, rtype: 'NS', rclass: 'IN', ttl: 300,
    rdata: `ns.child.${zone}`, active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = childNs.etag;
  const delegatedSrv = await rest('POST', `${zonePath}/records`, {
    name: `_child._tcp.${zone}`, rtype: 'SRV', rclass: 'IN', ttl: 300,
    rdata: `10 20 5060 host.child.${zone}`, active: true,
  }, { etag: srvEtag, expected: 201 });
  srvEtag = delegatedSrv.etag;
  srvEtag = (await rest('GET', zonePath)).etag;
  await rest('DELETE', `${zonePath}/records/${activationSrv.data.id}?confirm=${activationSrv.data.id}`, undefined, { etag: srvEtag, expected: 204 });
  srvEtag = (await rest('GET', zonePath)).etag;
  await rest('DELETE', `${zonePath}/records/${activationTargetA.data.id}?confirm=${activationTargetA.data.id}`, undefined, { etag: srvEtag, expected: 204 });
  srvEtag = (await rest('GET', zonePath)).etag;
  await rest('DELETE', `${zonePath}/records/${srvCreated.data.id}?confirm=${srvCreated.data.id}`, undefined, { etag: srvEtag, expected: 204 });
  srvEtag = (await rest('GET', zonePath)).etag;
  await rest('DELETE', `${zonePath}/records/${srvTargetA.data.id}?confirm=${srvTargetA.data.id}`, undefined, { etag: srvEtag, expected: 204 });
  pass('RFC 2782 active-zone checks reject missing/alias local targets and protect referenced addresses while allowing external/delegated targets');

  const cliTxt = cli(['records', 'create', zone, '--name', `cli.${zone}`, '--type', 'TXT', '--rdata', 'cli=created', '--ttl', '300']);
  assert.equal(cliTxt.rdata, '"cli=created"', 'a single unquoted TXT word is stored in the canonical quoted form');
  const cliTxtUpdate = cli(['records', 'update', zone, String(cliTxt.id), '--rdata', 'cli=updated', '--active', 'false']);
  assert.equal(cliTxtUpdate.rdata, '"cli=updated"');
  assert.equal(cliTxtUpdate.active, false);
  cli(['records', 'delete', zone, String(cliTxt.id), '--yes']);
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.id === cliTxt.id), false);
  pass('CLI record create/update/delete is visible through REST');

  const initialized = await mcp.request('initialize', {
    protocolVersion: '2025-11-25', capabilities: {}, clientInfo: { name: 'rdns-parity', version: '1' },
  });
  assert.equal(initialized.result.protocolVersion, '2025-11-25');
  const restHealthBeforeMcp = (await rest('GET', '/api/v1/health')).data;
  const cliHealth = cli(['health']);
  const mcpHealth = (await mcp.call('dns_api_health')).value;
  const pickHealth = h => ({
    status: h.status,
    process: h.process,
    database: h.database,
    listeners: h.listeners,
    rpz_status: h.rpz?.status,
    warnings: h.warnings,
  });
  assert.equal(mcpHealth.status, 'ok');
  assert.ok(Array.isArray(mcpHealth.warnings));
  assert.deepEqual(pickHealth(cliHealth), pickHealth(restHealthBeforeMcp), 'CLI health differs from REST health');
  assert.deepEqual(pickHealth(mcpHealth), pickHealth(restHealthBeforeMcp), 'MCP health differs from REST health');
  pass('MGMT-002 REST, CLI and MCP health endpoints return identical process, database, listener, RPZ and warning state');
  const mcpCapabilities = (await mcp.call('dns_capabilities')).value;
  assert.deepEqual(mcpCapabilities, capabilities.data);
  pass('MCP capability contract matches authenticated REST and CLI');
  const currentRuntimeStats = (await rest('GET', '/api/v1/runtime/stats')).data;
  const mcpStats = (await mcp.call('dns_runtime_stats')).value;
  assert.deepEqual({ cache: mcpStats.cache, udp: mcpStats.udp }, { cache: currentRuntimeStats.cache, udp: currentRuntimeStats.udp });
  pass('MCP runtime stats match the versioned REST cache and UDP counters');
  let mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
  assert.equal(mcpZone.active, true);
  const mcpA = await mcp.call('dns_create_record', {
    zone, if_match: mcpZone.etag, name: `mcp.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.20', active: true,
  });
  assert.equal(mcpA.isError, false, mcpA.text);
  const mcpRecordDetail = await mcp.call('dns_get_record', { zone, id: mcpA.value.id });
  assert.equal(mcpRecordDetail.isError, false, mcpRecordDetail.text);
  assert.equal(mcpRecordDetail.value.id, mcpA.value.id);
  assert.equal(mcpRecordDetail.value.etag, mcpA.value.etag);
  const mcpAUpdate = await mcp.call('dns_update_record', {
    zone, id: mcpA.value.id, if_match: mcpA.value.etag, rdata: '192.0.2.21',
  });
  assert.equal(mcpAUpdate.isError, false, mcpAUpdate.text);
  const restAfterMcp = (await restList(`${zonePath}/records`));
  assert.equal(restAfterMcp.find(item => item.id === mcpA.value.id)?.rdata, '192.0.2.21');
  mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
  const mcpZoneUpdate = await mcp.call('dns_update_zone', { name: zone, if_match: mcpZone.etag, soa_retry: 1200 });
  assert.equal(mcpZoneUpdate.isError, false, mcpZoneUpdate.text);
  assert.equal(mcpZoneUpdate.value.soa_retry, 1200);
  assert.equal((await rest('GET', zonePath)).data.soa_retry, 1200);
  pass('MCP record detail GET and create/update share the committed record and SOA state with REST');

  const raceOwner = `concurrent.${zone}`;
  const raceCreated = await rest('POST', `${zonePath}/records`, {
    name: raceOwner, rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: 'initial', active: false,
  }, { etag: (await rest('GET', zonePath)).etag, expected: 201 });
  const contenders = await Promise.all(['writer-a', 'writer-b'].map(async rdata => {
    const response = await fetch(`${apiUrl}${zonePath}/records/${raceCreated.data.id}`, {
      method: 'PUT',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        'If-Match': raceCreated.etag,
      },
      body: JSON.stringify({ rdata }),
    });
    return { rdata, status: response.status, body: await response.text() };
  }));
  assert.deepEqual(contenders.map(item => item.status).sort((a, b) => a - b), [200, 412],
    `concurrent stale-revision writes were not serialized: ${contenders.map(item => item.status).join(', ')}`);
  const winner = contenders.find(item => item.status === 200);
  // The API stores TXT in the canonical quoted form.
  const winnerRdata = `"${winner.rdata}"`;
  const raceRows = (await restList(`${zonePath}/records`));
  assert.equal(raceRows.find(item => item.id === raceCreated.data.id)?.rdata, winnerRdata);
  assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === raceCreated.data.id)?.rdata, winnerRdata);
  const raceMcpRows = await mcp.call('dns_list_records', { zone, limit: 1000 });
  assert.equal(raceMcpRows.value.items.find(item => item.id === raceCreated.data.id)?.rdata, winnerRdata);
  await rest('DELETE', `${zonePath}/records/${raceCreated.data.id}?confirm=${raceCreated.data.id}`, undefined, {
    etag: (await rest('GET', zonePath)).etag, expected: 204,
  });
  pass(`simultaneous writes with one revision accept exactly one winner and return the committed value across surfaces`);

  const invalidName = `outside.invalid.test.`;
  const invalidBody = { name: invalidName, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.99' };
  const invalidRest = await rest('POST', `${zonePath}/records`, invalidBody, { etag: (await rest('GET', zonePath)).etag, expected: 400 });
  assert.match(invalidRest.data.error, /inside the selected zone/);
  assert.equal(invalidRest.data.field, 'name');
  assert.equal(invalidRest.data.code, 'name_outside_zone');
  assert.match(invalidRest.data.request_id, /^[0-9a-f]{32}$/);
  assert.equal(invalidRest.data.request_id, invalidRest.response.headers.get('x-request-id'));
  const invalidRdataRest = await rest('POST', `${zonePath}/records`, {
    name: `bad-rdata.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '999.0.2.1', active: true,
  }, { etag: (await rest('GET', zonePath)).etag, expected: 400 });
  assert.equal(invalidRdataRest.data.field, 'rdata');
  assert.equal(invalidRdataRest.data.code, 'invalid_rdata');
  const invalidCli = spawnSync(cliPath, ['--url', apiUrl, 'records', 'create', zone, '--name', invalidName, '--type', 'A', '--rdata', '192.0.2.99'], {
    encoding: 'utf8', env: { ...process.env, RDNS_API_TOKEN: token }, timeout: 15000,
  });
  assert.equal(invalidCli.status, 1);
  assert.match(invalidCli.stderr, /inside the selected zone \(code: name_outside_zone, field: name, request_id: [0-9a-f]{32}\)$/m);
  mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
  const invalidMcp = await mcp.call('dns_create_record', { zone, if_match: mcpZone.etag, ...invalidBody });
  assert.equal(invalidMcp.isError, true);
  assert.match(invalidMcp.text, /inside the selected zone \(code: name_outside_zone, field: name, request_id: [0-9a-f]{32}\)$/);
  pass('REST, CLI, and MCP reject the same out-of-zone record with equivalent validation');
  pass('MGMT-025 REST, rdns-admin and MCP report the same out-of-zone record with code name_outside_zone, field name and the request ID the server assigned (body and X-Request-Id agree); an injected database failure is code internal with no database text');

  for (const rclass of ['CH', 'HS']) {
    const classBody = {
      name: `class-check-${rclass.toLowerCase()}.${zone}`, rtype: 'TXT', rclass,
      ttl: 300, rdata: 'class-check', active: true,
    };
    const classRest = await rest('POST', `${zonePath}/records`, classBody, {
      etag: (await rest('GET', zonePath)).etag, expected: 400,
    });
    assert.equal(classRest.data.field, 'rclass');
    assert.match(classRest.data.error, /class IN only/i);

    const classCli = spawnSync(cliPath, ['--url', apiUrl, 'records', 'create', zone,
      '--name', classBody.name, '--type', 'TXT', '--rclass', rclass, '--ttl', '300', '--rdata', 'class-check'], {
      encoding: 'utf8', env: { ...process.env, RDNS_API_TOKEN: token }, timeout: 15000,
    });
    assert.equal(classCli.status, 1, `CLI accepted ${rclass} class`);
    assert.match(classCli.stderr, /class IN only/i);

    mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
    const classMcp = await mcp.call('dns_create_record', { zone, if_match: mcpZone.etag, ...classBody });
    assert.equal(classMcp.isError, true, `MCP accepted ${rclass} class`);
    assert.match(classMcp.text, /class IN only/i);
  }
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name.startsWith('class-check-')), false,
    'rejected non-IN writes changed persisted records');
  pass('AUTH-010 rejects CH and HS writes consistently through REST, CLI, and MCP without persistence');

  // AUTH-003: SOA is a zone property. No surface may create it as an
  // ordinary record, by mnemonic or as RFC 3597 TYPE6, or turn an existing
  // record into one; rejected writes must not move the zone revision.
  const soaRevisionBefore = (await rest('GET', zonePath)).etag;
  for (const rtype of ['SOA', 'TYPE6']) {
    const soaBody = {
      name: zone, rtype, rclass: 'IN', ttl: 300,
      rdata: rtype === 'SOA' ? `ns1.${zone} hostmaster.${zone} 7 3600 900 604800 300` : '\\# 0', active: true,
    };
    const soaRest = await rest('POST', `${zonePath}/records`, soaBody, { etag: soaRevisionBefore, expected: 400 });
    assert.equal(soaRest.data.field, 'rtype', `REST rejected ${rtype} for another reason`);
    const soaCli = spawnSync(cliPath, ['--url', apiUrl, 'records', 'create', zone,
      '--name', zone, '--type', rtype, '--ttl', '300', '--rdata', soaBody.rdata], {
      encoding: 'utf8', env: { ...process.env, RDNS_API_TOKEN: token }, timeout: 15000,
    });
    assert.equal(soaCli.status, 1, `CLI accepted an ${rtype} record`);
    mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
    const soaMcp = await mcp.call('dns_create_record', { zone, if_match: mcpZone.etag, ...soaBody });
    assert.equal(soaMcp.isError, true, `MCP accepted an ${rtype} record`);
  }
  assert.equal((await rest('GET', zonePath)).etag, soaRevisionBefore, 'rejected SOA writes moved the zone revision');
  const soaTarget = await rest('POST', `${zonePath}/records`, {
    name: `soa-target.${zone}`, rtype: 'TXT', rclass: 'IN', ttl: 300, rdata: 'soa-target', active: true,
  }, { etag: soaRevisionBefore, expected: 201 });
  const soaTargetPath = `${zonePath}/records/${soaTarget.data.id}`;
  const soaUpdate = await rest('PUT', soaTargetPath, { rtype: 'SOA', name: zone,
    rdata: `ns1.${zone} hostmaster.${zone} 7 3600 900 604800 300` }, { etag: soaTarget.etag, expected: 400 });
  assert.equal(soaUpdate.data.field, 'rtype');
  await rest('DELETE', `${soaTargetPath}?confirm=${soaTarget.data.id}`, undefined, { etag: soaTarget.etag, expected: 204 });
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.rtype === 'SOA' || item.rtype === 'TYPE6'), false,
    'a rejected SOA write was persisted as an ordinary record');
  pass('AUTH-003 rejects SOA and TYPE6 ordinary records through REST, CLI, and MCP, and updates to SOA, without persistence or a revision change');

  browser = await chromium.launch({ headless: true });
  page = await browser.newPage({ viewport: { width: 1440, height: 1000 } });
  page.setDefaultTimeout(10000);
  page.on('pageerror', error => browserErrors.push(error.message));
  page.on('response', response => {
    if (response.url().includes('/api/v1/') && response.status() >= 400) {
      const expectedOutageHealth = databaseOutage && response.status() === 503 && new URL(response.url()).pathname === '/api/v1/health';
      if (response.status() >= 500 && !expectedOutageHealth) browserErrors.push(`API HTTP ${response.status()}`);
      void response.text().then(
        body => browserApiFailures.push(`${response.status()} ${response.url()}: ${body}`),
        () => {},
      );
    }
  });
  await page.goto(uiUrl, { waitUntil: 'networkidle' });
  await page.getByLabel('Bearer token').fill(token);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  await page.getByText('API and database reachable').first().waitFor();
  await page.getByRole('link', { name: 'Analytics' }).click();
  await page.getByRole('heading', { name: 'Analytics' }).waitFor();
  await page.getByText('Cache hits', { exact: true }).waitFor();
  await page.getByText('UDP listener', { exact: true }).waitFor();
  pass('authenticated Analytics page renders live runtime cache and UDP statistics');

  // MGMT-019: verify four-surface parity (REST, CLI, MCP and UI) for append-only audit events.
  const restAudit = (await rest('GET', `/api/v1/audit?zone=${encodeURIComponent(zone)}&limit=5`)).data;
  const cliAudit = cli(['audit', 'list', '--zone', zone, '--limit', '5']);
  const mcpAudit = (await mcp.call('dns_list_audit_events', { zone, limit: 5 })).value;
  assert.ok(Array.isArray(restAudit.items) && restAudit.items.length >= 3,
    `expected at least 3 audit events for ${zone}, got ${JSON.stringify(restAudit)}`);
  assert.deepEqual(cliAudit, restAudit, 'CLI audit list differs from REST /api/v1/audit');
  assert.deepEqual(mcpAudit, restAudit, 'MCP dns_list_audit_events differs from REST /api/v1/audit');
  await page.getByRole('link', { name: 'Audit log', exact: true }).click();
  await page.getByRole('heading', { name: 'Audit log', level: 1 }).waitFor();
  await page.getByRole('textbox', { name: 'Zone', exact: true }).fill(zone);
  await page.getByRole('button', { name: 'Apply filters', exact: true }).click();
  const newestAudit = restAudit.items[0];
  const newestAuditRow = page.locator(`[data-audit-row="${newestAudit.id}"]`);
  await newestAuditRow.waitFor();
  const newestAuditText = (await newestAuditRow.textContent()) ?? '';
  assert.ok(newestAuditText.includes(newestAudit.action), `UI audit row missing action ${newestAudit.action}: ${newestAuditText}`);
  assert.ok(newestAuditText.includes(newestAudit.actor), `UI audit row missing actor ${newestAudit.actor}: ${newestAuditText}`);
  pass('MGMT-019 REST, CLI, MCP and UI Audit log return identical append-only audit events for zone mutations');

  await page.getByRole('link', { name: 'Settings' }).click();
  await page.getByRole('heading', { name: 'Settings' }).waitFor();
  // UX-12 & UI-010: mode/capability enums read as words and server settings are labeled read-only.
  await page.locator('[data-server-settings-boundary]').waitFor();
  await page.getByText(/Server .* · API v1 · Authoritative and recursive resolver/).waitFor();
  const udpCapability = page.getByRole('row').filter({ hasText: 'UDP' });
  assert.match((await udpCapability.textContent()) ?? '', /4096/);
  assert.match((await udpCapability.textContent()) ?? '', /Concurrent UDP queries|Query UDP simultanee/);
  const tcpCapability = page.getByRole('row').filter({ hasText: 'TCP' });
  assert.match((await tcpCapability.textContent()) ?? '', /768/);
  assert.match((await tcpCapability.textContent()) ?? '', /512/);
  const dohCapability = page.getByRole('row').filter({ hasText: 'DOH' });
  assert.match((await dohCapability.textContent()) ?? '', /doh\s*Not in use \(implemented\).*Not in use \(implemented\)/i);
  const doqCapability = page.getByRole('row').filter({ hasText: 'DOQ' });
  assert.match((await doqCapability.textContent()) ?? '', /doq\s*Not in use \(implemented\).*Not in use \(implemented\)/i);
  const dotCapability = page.getByRole('row').filter({ hasText: 'DOT' });
  assert.match((await dotCapability.textContent()) ?? '', /dot\s*Not in use \(partially supported\).*Not in use \(implemented\)/i);
  assert.match((await dotCapability.textContent()) ?? '', /256/);
  assert.match((await dotCapability.textContent()) ?? '', /TLS handshake timeout \(s\)|Timeout handshake TLS \(s\)/);
  pass('authenticated Settings page renders live role-specific transport capabilities and limitations');

  // The status page shows exactly what REST health and capabilities return.
  const restHealth = (await rest('GET', '/api/v1/health')).data;
  const restCapabilities = (await rest('GET', '/api/v1/capabilities')).data;
  await page.getByRole('link', { name: 'Server status', exact: true }).click();
  await page.getByRole('heading', { name: 'Server status', level: 1 }).waitFor();
  const shownReadiness = await readStatusPage(page);
  for (const component of ['process', 'database', 'listeners']) {
    assert.equal(shownReadiness[component].value, restHealth[component], `status page ${component} value differs from REST health`);
    assert.equal(shownReadiness[component].text, restHealth[component] === 'ok' ? 'Ready' : 'Unavailable',
      `status page ${component} state does not follow REST health`);
  }
  // The mode reads as words (UX-12); the versions as the server sent them.
  const modeWords = { resolver: 'Recursive resolver', authoritative: 'Authoritative', both: 'Authoritative and recursive resolver' };
  for (const field of ['server_version', 'api_schema_version', 'mode', 'schema_version']) {
    const expected = field === 'mode' ? modeWords[restCapabilities.mode] : String(restCapabilities[field]);
    assert.equal(await page.locator(`[data-capability="${field}"] dd`).textContent(), expected,
      `status page ${field} differs from REST capabilities`);
  }
  const shownTransports = await page.locator('tbody tr').evaluateAll(rows => rows.map(row => ({
    name: row.querySelector('th')?.textContent, cells: [...row.querySelectorAll('td')].map(cell => cell.textContent),
  })));
  assert.deepEqual(shownTransports.map(row => row.name).sort(), Object.keys(restCapabilities.transports).sort(),
    'status page transports differ from REST capabilities');
  // UX-12: each REST enum reads as its English words; addresses stay as configured.
  const stateWords = { enabled: 'In use', disabled: 'Not in use' };
  const implementationWords = { implemented: 'implemented', partially_supported: 'partially supported', unsupported: 'not supported' };
  const direction = capability => `${stateWords[capability.state]} (${implementationWords[capability.implementation]})`;
  for (const row of shownTransports) {
    const transport = restCapabilities.transports[row.name];
    assert.ok(row.cells[0].startsWith(direction(transport.listener)), `${row.name} listener cell: ${row.cells[0]}`);
    const addresses = transport.listener.addresses ?? [];
    if (addresses.length) assert.ok(row.cells[0].endsWith(` · ${addresses.join(', ')}`), `${row.name} listener addresses: ${row.cells[0]}`);
    assert.equal(row.cells[1], direction(transport.upstream), `${row.name} upstream cell`);
  }
  pass('MGMT-002 status page shows process, database and listener readiness as separate items equal to REST GET /api/v1/health, and shows server version, API schema version, mode, capability schema version and every transport equal to REST GET /api/v1/capabilities');

  // tests/parity/run.sh opens IPv4 recursion explicitly, so the server must report it on every health read.
  const openRecursionWarning = 'Recursive DNS is open to all IPv4 sources';
  assert.ok(restHealth.warnings.includes(openRecursionWarning), `REST health does not report open recursion: ${JSON.stringify(restHealth.warnings)}`);
  const shellWarnings = () => page.locator('[data-health-warnings] li').allTextContents();
  assert.deepEqual(await page.locator('[data-status-warnings] li').allTextContents(), restHealth.warnings,
    'status page warnings differ from REST health');
  assert.deepEqual(await shellWarnings(), restHealth.warnings, 'shell indicator warnings differ from REST health');
  assert.equal(await page.locator('[data-health-warnings] button').count(), 0, 'the shell warning indicator must not be dismissible');
  await Promise.all([
    page.waitForResponse(response => new URL(response.url()).pathname === '/api/v1/health'),
    page.getByRole('button', { name: 'Refresh', exact: true }).click(),
  ]);
  await page.getByRole('button', { name: 'Refresh', exact: true }).and(page.locator(':enabled')).waitFor();
  assert.deepEqual(await page.locator('[data-status-warnings] li').allTextContents(), restHealth.warnings,
    'status page warnings changed after a refresh');
  await page.getByRole('link', { name: 'DNS zones' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  assert.deepEqual(await shellWarnings(), restHealth.warnings, 'the shell indicator is missing outside the status page');
  await page.locator('[data-health-warnings] a').focus();
  await page.keyboard.press('Enter');
  await page.getByRole('heading', { name: 'Server status', level: 1 }).waitFor();
  pass(`REC-009 explicit open recursion: the warning "Recursive DNS is open to all IPv4 sources" from REST GET /api/v1/health appears verbatim on the status page and in the shell indicator, stays after a refresh and on the zones page, has no dismiss control, and its link opens the status page from the keyboard`);
  await page.getByRole('link', { name: 'DNS zones' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  await page.getByRole('link', { name: `Open ${zone}` }).click();
  await page.getByRole('heading', { name: zone }).waitFor();
  const mcpRow = page.getByRole('row').filter({ hasText: `mcp.${zone}` });
  await mcpRow.getByText('192.0.2.21', { exact: true }).waitFor();
  pass('UI authenticates and reads zone/record state written by CLI and MCP');

  await page.getByRole('button', { name: 'New record' }).click();
  let dialog = page.getByRole('dialog', { name: 'New record' });
  // UX-27: the class is stated as fixed text, not offered as a control.
  assert.equal(await dialog.locator('[data-record-class]').textContent(), 'IN');
  assert.equal(await dialog.locator('select').count(), 0);
  await dialog.getByLabel('Fully qualified name').fill(invalidName);
  await dialog.getByLabel('Record type').fill('A');
  await dialog.getByLabel('Address').fill('192.0.2.99');
  await dialog.getByRole('button', { name: 'Save record' }).click();
  await dialog.getByRole('alert').filter({ hasText: 'The name must belong to the selected zone.' }).waitFor();
  assert.equal(await dialog.getByLabel('Fully qualified name').getAttribute('aria-invalid'), 'true');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === invalidName), false);
  pass('UI prevents out-of-zone owner input locally and associates the accessible error with the name');

  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(`bad-ip.${zone}`);
  await dialog.getByLabel('Address').fill('999.0.2.1');
  await dialog.getByRole('button', { name: 'Save record' }).click();
  await dialog.getByRole('alert').filter({ hasText: 'Enter a valid IPv4 address.' }).waitFor();
  assert.equal(await dialog.getByLabel('Address').getAttribute('aria-invalid'), 'true');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === `bad-ip.${zone}`), false);
  pass('UI validates IPv4 locally and announces the field error accessibly without writing');

  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(`mcp.${zone}`);
  await dialog.getByLabel('Record type').fill('CNAME');
  await dialog.getByLabel('TTL (seconds)').fill('300');
  await dialog.getByLabel('Target').fill(`alias-target.${zone}`);
  await dialog.getByRole('button', { name: 'Save record' }).click();
  // The server's cname_conflict, worded by its code (UI-005).
  await dialog.getByText('A CNAME cannot share its name with other active records.', { exact: true }).waitFor();
  assert.equal(await dialog.getByLabel('Fully qualified name').getAttribute('aria-invalid'), 'true');
  await dialog.getByRole('button', { name: 'Cancel' }).click();
  pass('Structured API conflict identifies the owner field and renders an accessible inline error');

  const uiName = `ui.${zone}`;
  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(uiName);
  await dialog.getByLabel('Record type').fill('TXT');
  await dialog.getByLabel('TTL (seconds)').fill('300');
  await dialog.getByLabel('Text').fill('ui=created');
  await dialog.getByRole('button', { name: 'Save record' }).click();
  let uiRow = page.getByRole('row').filter({ hasText: uiName });
  await uiRow.getByText('"ui=created"', { exact: true }).waitFor();
  await page.getByRole('button', { name: `Edit ${uiName} TXT` }).click();
  dialog = page.getByRole('dialog', { name: 'Edit record' });
  await dialog.getByLabel('Text').fill('ui=updated');
  await dialog.getByLabel('Record is active').uncheck();
  await dialog.getByRole('button', { name: 'Save record' }).click();
  uiRow = page.getByRole('row').filter({ hasText: uiName });
  await uiRow.getByText('"ui=updated"', { exact: true }).waitFor();
  await uiRow.locator('[data-state-label="inactive"]', { hasText: 'Inactive' }).waitFor();
  // UI-006: after the save and the list read back, focus is on the Edit button that opened the dialog, not on <body>.
  const focused = () => page.evaluate(() => {
    const element = document.activeElement;
    return { tag: element?.tagName.toLowerCase() ?? null, label: element?.getAttribute('aria-label') ?? null, text: element?.textContent ?? null };
  });
  const focusedAfterSave = await page.waitForFunction(label => document.activeElement?.getAttribute('aria-label') === label, `Edit ${uiName} TXT`, { timeout: 5000 })
    .then(focused, focused);
  assert.deepEqual({ tag: focusedAfterSave.tag, label: focusedAfterSave.label }, { tag: 'button', label: `Edit ${uiName} TXT` }, `focus after saving a record: ${JSON.stringify(focusedAfterSave)}`);
  const uiCreated = (await restList(`${zonePath}/records`)).find(item => item.name === uiName);
  assert.equal(uiCreated?.rdata, '"ui=updated"');
  assert.equal(uiCreated?.active, false);
  assert.equal(uiCreated?.rclass, 'IN', 'UI did not preserve the only supported zone class');
  pass('UI creates and updates a record; REST confirms value and inactive state');

  const mxName = `mail.${zone}`;
  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(mxName);
  await dialog.getByLabel('Record type').fill('MX');
  await dialog.getByLabel('TTL (seconds)').fill('300');
  await dialog.getByLabel('Preference').fill('10');
  await dialog.getByLabel('Mail exchanger').fill(`mailhost.${zone}`);
  await dialog.getByRole('button', { name: 'Save record' }).click();
  await page.getByRole('row').filter({ hasText: mxName }).getByText(`10 mailhost.${zone}`, { exact: true }).waitFor();
  const mxCreated = (await restList(`${zonePath}/records`)).find(item => item.name === mxName);
  assert.equal(mxCreated?.rtype, 'MX');
  assert.equal(mxCreated?.rdata, `10 mailhost.${zone}`);
  pass('Schema-driven MX fields serialize to the canonical API RDATA format');
  // UI-006: the deleted row is gone, so focus goes to the row after it (or before it when it was the last).
  const neighbourOfMx = await page.getByRole('row').filter({ hasText: mxName }).evaluate(row => (row.nextElementSibling ?? row.previousElementSibling)?.querySelector('th')?.textContent ?? null);
  assert.ok(neighbourOfMx, 'the MX row has no neighbour row to take focus');
  await page.getByRole('button', { name: `Delete ${mxName} MX` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: mxName }).waitFor({ state: 'detached' });
  const focusedAfterDelete = await page.waitForFunction(name => document.activeElement?.matches('tbody th[scope="row"]') && document.activeElement.textContent === name, neighbourOfMx, { timeout: 5000 })
    .then(focused, focused);
  assert.deepEqual(focusedAfterDelete, { tag: 'th', label: null, text: neighbourOfMx }, `focus after deleting a record: ${JSON.stringify(focusedAfterDelete)}`);
  pass('UI-006 focus returns by one rule in the real browser: after a record save document.activeElement is the Edit button that opened the dialog, and after a record delete it is the row header of the neighbouring row, never <body>');

  const naptrName = `sip.${zone}`;
  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(naptrName);
  await dialog.getByLabel('Record type').fill('NAPTR');
  await dialog.getByLabel('TTL (seconds)').fill('300');
  await dialog.getByLabel('Order').fill('100');
  await dialog.getByLabel('Preference').fill('10');
  await dialog.getByLabel('Flags').fill('s');
  await dialog.getByLabel('Service').fill('SIP+D2U');
  await dialog.getByLabel('Replacement').fill(`sip-target.${zone}`);
  await dialog.getByRole('button', { name: 'Save record' }).click();
  const naptrRdata = `100 10 "s" "SIP+D2U" "" sip-target.${zone}`;
  const naptrRow = page.getByRole('row').filter({ hasText: naptrName });
  await naptrRow.getByText(naptrRdata, { exact: true }).waitFor();
  const naptrRest = (await restList(`${zonePath}/records`)).find(item => item.name === naptrName);
  assert.equal(naptrRest?.rtype, 'NAPTR');
  assert.equal(naptrRest?.rdata, naptrRdata);
  assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === naptrRest.id)?.rdata, naptrRdata);
  const naptrMcpList = await mcp.call('dns_list_records', { zone, limit: 1000 });
  assert.equal(naptrMcpList.isError, false, naptrMcpList.text);
  assert.equal(naptrMcpList.value.items.find(item => item.id === naptrRest.id)?.rdata, naptrRdata);
  pass('Structured NAPTR editor writes canonical RDATA shared by REST, CLI, and MCP');
  await page.getByRole('button', { name: `Delete ${naptrName} NAPTR` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: naptrName }).waitFor({ state: 'detached' });
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === naptrName), false);

  const certName = `certificate.${zone}`;
  await page.getByRole('button', { name: 'New record' }).click();
  dialog = page.getByRole('dialog', { name: 'New record' });
  await dialog.getByLabel('Fully qualified name').fill(certName);
  await dialog.getByLabel('Record type').fill('CERT');
  await dialog.getByLabel('TTL (seconds)').fill('300');
  await dialog.getByLabel('Certificate type').fill('PKIX');
  await dialog.getByLabel('Key tag').fill('38696');
  await dialog.getByLabel('Algorithm').fill('8');
  await dialog.getByLabel('Certificate / CRL Base64').fill('AQIDBA==');
  await dialog.getByRole('button', { name: 'Save record' }).click();
  const certRdata = 'PKIX 38696 8 AQIDBA==';
  const certRow = page.getByRole('row').filter({ hasText: certName });
  await certRow.getByText(certRdata, { exact: true }).waitFor();
  const certRest = (await restList(`${zonePath}/records`)).find(item => item.name === certName);
  assert.equal(certRest?.rtype, 'CERT');
  assert.equal(certRest?.rdata, certRdata);
  assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === certRest.id)?.rdata, certRdata);
  const certMcpList = await mcp.call('dns_list_records', { zone, limit: 1000 });
  assert.equal(certMcpList.isError, false, certMcpList.text);
  assert.equal(certMcpList.value.items.find(item => item.id === certRest.id)?.rdata, certRdata);
  pass('Structured CERT editor writes canonical RDATA shared by REST, CLI, and MCP');
  const expectedCertWire = Buffer.from('000197280801020304', 'hex');
  const certDeadline = Date.now() + 9000;
  let certAnswers = [];
  while (Date.now() < certDeadline) {
    certAnswers = await dnsRecord(certName, 37);
    if (certAnswers.some(record => record.type === 37 && record.data.equals(expectedCertWire))) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(certAnswers.some(record => record.type === 37 && record.data.equals(expectedCertWire)),
    `authoritative CERT wire data did not match: ${certAnswers.map(record => `${record.type}:${record.data.toString('hex')}`).join(', ')}`);
  pass('CERT presentation is persisted and served as the expected authoritative wire bytes');

  const dnskeyRdata = '257 3 15 AQIDBA==';
  const dnskeyWire = Buffer.from('0101030f01020304', 'hex');
  const dsRdata = `38696 15 2 ${'ab'.repeat(32)}`;
  const dsWire = Buffer.from(`97280f02${'ab'.repeat(32)}`, 'hex');
  const rrsigOwner = `rrsig.${zone}`;
  const rrsigLabels = rrsigOwner.split('.').length;
  const rrsigRdata = `A 15 ${rrsigLabels} 300 20300101000000 20200101000000 38696 ${zone} AQIDBA==`;
  const rrsigWireHeader = Buffer.alloc(18);
  rrsigWireHeader.writeUInt16BE(1, 0); // A
  rrsigWireHeader[2] = 15;
  rrsigWireHeader[3] = rrsigLabels;
  rrsigWireHeader.writeUInt32BE(300, 4);
  rrsigWireHeader.writeUInt32BE(Date.parse('2030-01-01T00:00:00Z') / 1000, 8);
  rrsigWireHeader.writeUInt32BE(Date.parse('2020-01-01T00:00:00Z') / 1000, 12);
  rrsigWireHeader.writeUInt16BE(38696, 16);
  const rrsigWire = Buffer.concat([rrsigWireHeader, encodeDnsName(zone), Buffer.from([1, 2, 3, 4])]);
  const dkimValue = `v=DKIM1; k=rsa; p=${'M'.repeat(282)}`;
  assert.equal(Buffer.byteLength(dkimValue), 300);
  const dkimRdata = `"${dkimValue.slice(0, 255)}" "${dkimValue.slice(255)}"`;
  const dkimWire = Buffer.concat([Buffer.from([255]), Buffer.from(dkimValue.slice(0, 255)), Buffer.from([45]), Buffer.from(dkimValue.slice(255))]);

  const rtTarget = `relay.${zone}`;
  let rtSetupEtag = (await rest('GET', zonePath)).etag;
  for (const addressRecord of [
    { name: rtTarget, rtype: 'A', rdata: '192.0.2.211' },
    { name: rtTarget, rtype: 'AAAA', rdata: '2001:db8::211' },
    { name: rtTarget, rtype: 'X25', rdata: '311061700956' },
    { name: rtTarget, rtype: 'ISDN', rdata: '"150862028003217" "004"' },
    { name: `mx.${zone}`, rtype: 'A', rdata: '192.0.2.25' },
    { name: `mx.${zone}`, rtype: 'AAAA', rdata: '2001:db8::25' },
    { name: `ns2.${zone}`, rtype: 'A', rdata: '192.0.2.12' },
    { name: `ns2.${zone}`, rtype: 'AAAA', rdata: '2001:db8::12' },
    { name: `sip-target.${zone}`, rtype: 'A', rdata: '192.0.2.33' },
    { name: `sip-target.${zone}`, rtype: 'AAAA', rdata: '2001:db8::33' },
  ]) {
    const created = await rest('POST', `${zonePath}/records`, {
      name: addressRecord.name, rtype: addressRecord.rtype, rclass: 'IN', ttl: 300,
      rdata: addressRecord.rdata, active: true,
    }, { etag: rtSetupEtag, expected: 201 });
    rtSetupEtag = created.etag;
  }
  // The setup writes advance the zone revision outside the browser. Reload so
  // subsequent UI mutations use the current strong ETag instead of a stale one.
  await page.reload();
  await page.getByRole('heading', { name: zone }).waitFor();

  await assertNxnameFormerr(`matrix-a.${zone}`);
  await assertNxnameFormerr(`matrix-a.${zone}`, { tcp: true });
  await assertNxnameFormerr(`matrix-a.${zone}`, { dnssecOk: true, checkingDisabled: true });

  for (const fixture of [
    { name: `matrix-a.${zone}`, type: 'A', fields: [['Address', '192.0.2.77']], rdata: '192.0.2.77', wire: Buffer.from([192, 0, 2, 77]), code: 1 },
    { name: `matrix-txt.${zone}`, type: 'TXT', fields: [['Text', 'parity=matrix']], rdata: '"parity=matrix"', wire: Buffer.concat([Buffer.from([13]), Buffer.from('parity=matrix')]), code: 16 },
    // RFC 1035 §3.3.14: a 300-octet DKIM-like value as two character-strings
    // (255 + 45), each served with its own length octet.
    // Typed as a plain value: the form splits it into 255 + 45 octets by itself.
    { name: `selector._domainkey.${zone}`, type: 'TXT', fields: [['Text', dkimValue]], rdata: dkimRdata, wire: dkimWire, code: 16, multiString: true },
    // An SPF policy typed as a plain value, with spaces and no quoting by hand.
    { name: `spf.${zone}`, type: 'TXT', fields: [['Text', 'v=spf1 mx -all']], rdata: '"v=spf1 mx -all"', wire: Buffer.concat([Buffer.from([14]), Buffer.from('v=spf1 mx -all')]), code: 16 },
    { name: `matrix-mx.${zone}`, type: 'MX', fields: [['Preference', '25'], ['Mail exchanger', `mx.${zone}`]], rdata: `25 mx.${zone}`, wire: Buffer.concat([Buffer.from('0019', 'hex'), encodeDnsName(`mx.${zone}`)]), code: 15, additionalOwner: `mx.${zone}` },
    { name: `matrix-naptr.${zone}`, type: 'NAPTR', fields: [['Order', '100'], ['Preference', '10'], ['Flags', 's'], ['Service', 'SIP+D2U'], ['Regular expression', ''], ['Replacement', `sip-target.${zone}`]], rdata: `100 10 "s" "SIP+D2U" "" sip-target.${zone}`, wire: Buffer.concat([Buffer.from('0064000a0173075349502b44325500', 'hex'), encodeDnsName(`sip-target.${zone}`)]), code: 35 },
    { name: `matrix-cert.${zone}`, type: 'CERT', fields: [['Certificate type', 'PKIX'], ['Key tag', '38696'], ['Algorithm', '8'], ['Certificate / CRL Base64', 'AQIDBA==']], rdata: 'PKIX 38696 8 AQIDBA==', wire: Buffer.from('000197280801020304', 'hex'), code: 37 },
    { name: `ipv6.${zone}`, type: 'AAAA', fields: [['Address', '2001:db8::10']], rdata: '2001:db8::10', wire: encodeIpv6('2001:db8::10'), code: 28 },
    { name: zone, type: 'NS', fields: [['Target', `ns2.${zone}`]], rdata: `ns2.${zone}`, wire: encodeDnsName(`ns2.${zone}`), code: 2, additionalOwner: `ns2.${zone}` },
    { name: `alias.${zone}`, type: 'CNAME', fields: [['Target', `target.${zone}`]], rdata: `target.${zone}`, wire: encodeDnsName(`target.${zone}`), code: 5 },
    { name: `reverse.${zone}`, type: 'PTR', fields: [['Target', `host.${zone}`]], rdata: `host.${zone}`, wire: encodeDnsName(`host.${zone}`), code: 12 },
    { name: `_sip._tcp.service.${zone}`, type: 'SRV', fields: [['Priority', '10'], ['Weight', '5'], ['Port', '5060'], ['Target', `sip-target.${zone}`]], rdata: `10 5 5060 sip-target.${zone}`, wire: Buffer.concat([Buffer.from('000a000513c4', 'hex'), encodeDnsName(`sip-target.${zone}`)]), code: 33, additionalOwner: `sip-target.${zone}` },
    { name: `policy.${zone}`, type: 'CAA', fields: [['Flags', '0'], ['Tag', 'issue'], ['Value', 'letsencrypt.org; validationmethods=dns-01']], rdata: '0 issue "letsencrypt.org; validationmethods=dns-01"', wire: Buffer.concat([Buffer.from([0, 5]), Buffer.from('issue'), Buffer.from('letsencrypt.org; validationmethods=dns-01')]), code: 257 },
    { name: `_dns.${zone}`, type: 'SVCB', fields: [['Priority', '1'], ['Target', '.'], ['SvcParams', 'alpn=h2 dohpath=/dns-query{?dns}']], rdata: '1 . alpn=h2 dohpath=/dns-query{?dns}', wire: Buffer.from('00010000010003026832000700102f646e732d71756572797b3f646e737d', 'hex'), code: 64 },
    { name: `_https.${zone}`, type: 'HTTPS', fields: [['Priority', '1'], ['Target', '.'], ['SvcParams', 'tls-supported-groups=29,23']], rdata: '1 . tls-supported-groups=29,23', wire: Buffer.from('00010000090004001d0017', 'hex'), code: 65 },
    { name: `host-info.${zone}`, type: 'HINFO', fields: [['CPU', 'x86_64'], ['Operating system', 'Linux']], rdata: '"x86_64" "Linux"', wire: Buffer.from([6, ...Buffer.from('x86_64'), 5, ...Buffer.from('Linux')]), code: 13 },
    { name: `dname-cut.${zone}`, type: 'DNAME', fields: [['Target', `substituted.${zone}`]], rdata: `substituted.${zone}`, wire: encodeDnsName(`substituted.${zone}`), code: 39 },
    { name: `sshfp.${zone}`, type: 'SSHFP', fields: [['Algorithm', '4'], ['Fingerprint type', '2'], ['Fingerprint', 'ab'.repeat(32)]], rdata: `4 2 ${'ab'.repeat(32)}`, wire: Buffer.from(`0402${'ab'.repeat(32)}`, 'hex'), code: 44 },
    { name: `_443._tcp.tlsa.${zone}`, type: 'TLSA', fields: [['Usage', '3'], ['Selector', '1'], ['Matching type', '1'], ['Association data', 'ab'.repeat(32)]], rdata: `3 1 1 ${'ab'.repeat(32)}`, wire: Buffer.from(`030101${'ab'.repeat(32)}`, 'hex'), code: 52 },
    { name: `smimea.${zone}`, type: 'SMIMEA', fields: [['Usage', '3'], ['Selector', '1'], ['Matching type', '2'], ['Association data', 'cd'.repeat(64)]], rdata: `3 1 2 ${'cd'.repeat(64)}`, wire: Buffer.from(`030102${'cd'.repeat(64)}`, 'hex'), code: 53 },
    { name: `delegation-ds.${zone}`, type: 'DS', fields: [['Key tag', '38696'], ['Algorithm', '15'], ['Digest type', '2'], ['Digest', 'ab'.repeat(32)]], rdata: dsRdata, wire: dsWire, code: 43 },
    { name: `dnskey.${zone}`, type: 'DNSKEY', fields: [['Flags', '257'], ['Protocol', '3'], ['Algorithm', '15'], ['Public key', 'AQIDBA==']], rdata: dnskeyRdata, wire: dnskeyWire, code: 48 },
    { name: rrsigOwner, type: 'RRSIG', fields: [['RDATA', rrsigRdata]], rdata: rrsigRdata, wire: rrsigWire, code: 46 },
    { name: `delegation-ds.${zone}`, type: 'CDS', fields: [['Key tag', '38696'], ['Algorithm', '8'], ['Digest type', '2'], ['Digest', 'ab'.repeat(32)]], rdata: `38696 8 2 ${'ab'.repeat(32)}`, wire: Buffer.from(`97280802${'ab'.repeat(32)}`, 'hex'), code: 59 },
    { name: `delegation-key.${zone}`, type: 'CDNSKEY', fields: [['Flags', '257'], ['Protocol', '3'], ['Algorithm', '8'], ['Public key', 'AQIDBA==']], rdata: '257 3 8 AQIDBA==', wire: Buffer.from('0101030801020304', 'hex'), code: 60 },
    { name: `openpgp.${zone}`, type: 'OPENPGPKEY', fields: [['OpenPGP public key Base64', 'AQIDBA==']], rdata: 'AQIDBA==', wire: Buffer.from('01020304', 'hex'), code: 61 },
    { name: `nsec.${zone}`, type: 'NSEC', fields: [['Next domain name', `next.${zone}`], ['RR types present', 'A NS']], rdata: `next.${zone} A NS`, wire: Buffer.concat([encodeDnsName(`next.${zone}`), Buffer.from([0, 1, 0x60])]), code: 47 },
    { name: `00000000000000000000000000000000.nsec3.${zone}`, type: 'NSEC3', fields: [['Hash algorithm', '1'], ['Opt-Out flag', '0'], ['Iterations', '0'], ['Salt', '-'], ['Next hash (base32hex)', '0'.repeat(32)], ['RR types present', 'A NS']], rdata: `1 0 0 - ${'0'.repeat(32)} A NS`, wire: Buffer.concat([Buffer.from([1, 0, 0, 0, 0, 20]), Buffer.alloc(20), Buffer.from([0, 1, 0x60])]), code: 50 },
    { name: `nsec3param.${zone}`, type: 'NSEC3PARAM', fields: [['Hash algorithm', '1'], ['Flags', '0'], ['Iterations', '0'], ['Salt', 'a1b2']], rdata: '1 0 0 a1b2', wire: Buffer.from('0100000002a1b2', 'hex'), code: 51 },
    { name: `zonemd.${zone}`, type: 'ZONEMD', fields: [['ZONEMD serial', '20'], ['ZONEMD scheme', '1'], ['Hash algorithm', '1'], ['ZONEMD digest', 'ab'.repeat(48)]], rdata: `20 1 1 ${'ab'.repeat(48)}`, wire: Buffer.from(`000000140101${'ab'.repeat(48)}`, 'hex'), code: 63 },
    { name: `_https._tcp.uri.${zone}`, type: 'URI', fields: [['Priority', '10'], ['Weight', '1'], ['Target URI', 'https://example.com/path']], rdata: '10 1 "https://example.com/path"', wire: Buffer.from('000a000168747470733a2f2f6578616d706c652e636f6d2f70617468', 'hex'), code: 256 },
    { name: `responsible.${zone}`, type: 'RP', fields: [['RP mailbox name', `hostmaster.${zone}`], ['RP TXT name', `contact.${zone}`]], rdata: `hostmaster.${zone} contact.${zone}`, wire: Buffer.concat([encodeDnsName(`hostmaster.${zone}`), encodeDnsName(`contact.${zone}`)]), code: 17 },
    { name: `afsdb.${zone}`, type: 'AFSDB', fields: [['AFSDB subtype', '1'], ['Target', `bigbird.${zone}`]], rdata: `1 bigbird.${zone}`, wire: Buffer.concat([Buffer.from([0, 1]), encodeDnsName(`bigbird.${zone}`)]), code: 18 },
    { name: `x25.${zone}`, type: 'X25', fields: [['X.25 address', '311061700956']], rdata: '311061700956', wire: Buffer.from([0x0c, ...Buffer.from('311061700956')]), code: 19 },
    { name: `isdn.${zone}`, type: 'ISDN', fields: [['ISDN address', '150862028003217'], ['ISDN subaddress', '004']], rdata: '"150862028003217" "004"', wire: Buffer.from([15, ...Buffer.from('150862028003217'), 3, ...Buffer.from('004')]), code: 20 },
    { name: `rt.${zone}`, type: 'RT', fields: [['Preference', '2'], ['Intermediate host', `relay.${zone}`]], rdata: `2 relay.${zone}`, wire: Buffer.concat([Buffer.from([0, 2]), encodeDnsName(`relay.${zone}`)]), code: 21 },
    { name: `geolocation.${zone}`, type: 'LOC', fields: [['Latitude · degrees', '42'], ['Latitude · minutes', '21'], ['Latitude · seconds', '54'], ['Latitude · N/S', 'N'], ['Longitude · degrees', '71'], ['Longitude · minutes', '6'], ['Longitude · seconds', '18'], ['Longitude · E/W', 'W'], ['Altitude (m)', '-24m'], ['Size (m)', '30m'], ['Horizontal precision (m)', '10000m'], ['Vertical precision (m)', '10m']], rdata: '42 21 54 N 71 6 18 W -24m 30m 10000m 10m', wire: Buffer.from('0033161389172dd070be15f000988d20', 'hex'), code: 29 },
    { name: zone, type: 'CSYNC', fields: [['SOA serial', '66'], ['CSYNC flags', '3'], ['Selected DNS types', 'A NS AAAA']], rdata: '66 3 A NS AAAA', wire: Buffer.from('000000420003000460000008', 'hex'), code: 62 },
    { name: `wks.${zone}`, type: 'WKS', fields: [['Address', '192.0.2.25'], ['Protocol', 'TCP'], ['Ports or services', 'SMTP HTTP domain']], rdata: '192.0.2.25 TCP SMTP HTTP domain', wire: Buffer.from('c0000219060000004000000400000080', 'hex'), code: 11 },
    { name: `md.${zone}`, type: 'MD', fields: [['Target', `mail.${zone}`]], rdata: `mail.${zone}`, wire: encodeDnsName(`mail.${zone}`), code: 3 },
    { name: `mf.${zone}`, type: 'MF', fields: [['Target', `mail.${zone}`]], rdata: `mail.${zone}`, wire: encodeDnsName(`mail.${zone}`), code: 4 },
    { name: `mb.${zone}`, type: 'MB', fields: [['Target', `mailbox.${zone}`]], rdata: `mailbox.${zone}`, wire: encodeDnsName(`mailbox.${zone}`), code: 7 },
    { name: `mg.${zone}`, type: 'MG', fields: [['Target', `member.${zone}`]], rdata: `member.${zone}`, wire: encodeDnsName(`member.${zone}`), code: 8 },
    { name: `mr.${zone}`, type: 'MR', fields: [['Target', `new-name.${zone}`]], rdata: `new-name.${zone}`, wire: encodeDnsName(`new-name.${zone}`), code: 9 },
    { name: `minfo.${zone}`, type: 'MINFO', fields: [['Responsible mailbox', `postmaster.${zone}`], ['Error mailbox', `errors.${zone}`]], rdata: `postmaster.${zone} errors.${zone}`, wire: Buffer.concat([encodeDnsName(`postmaster.${zone}`), encodeDnsName(`errors.${zone}`)]), code: 14 },
    ...genericAssignedRrtypes.map(({ name: registryType, code }) => {
      const wire = genericAssignedRdata(code);
      const rdata = `\\# ${wire.length} ${wire.toString('hex')}`;
      return {
        name: `generic-type-${code}.${zone}`,
        type: `TYPE${code}`,
        registryType,
        fields: [['RDATA', rdata]],
        rdata,
        wire,
        code,
      };
    }),
  ]) {
    await page.getByRole('button', { name: 'New record' }).click();
    dialog = page.getByRole('dialog', { name: 'New record' });
    await dialog.getByLabel('Fully qualified name').fill(fixture.name);
    await dialog.getByLabel('Record type').fill(fixture.type);
    await dialog.getByLabel('TTL (seconds)').fill('300');
    for (const [label, value] of fixture.fields) await dialog.getByLabel(label, { exact: true }).fill(value);
    if (fixture.multiString) {
      assert.deepEqual(await dialog.locator('[data-txt-octets] li').allTextContents(), ['String 1: 255 octets', 'String 2: 45 octets']);
      assert.match(await dialog.locator('[data-txt-warning]').textContent(), /split into 2 strings/);
      pass('UI TXT form shows the octets of each character-string and warns, without blocking, when one value spans two strings');
    }
    await dialog.getByRole('button', { name: 'Save record' }).click();
    const recordRow = page.getByRole('row').filter({
      has: page.getByRole('rowheader', { name: fixture.name, exact: true }),
    });
    try {
      await recordRow.getByText(fixture.rdata, { exact: true }).waitFor();
    } catch (error) {
      const body = (await page.locator('body').innerText()).slice(-5000);
      const submittedName = await dialog.getByLabel('Fully qualified name').inputValue().catch(() => '<unavailable>');
      const inputs = await dialog.locator('input').evaluateAll(elements => elements.map(input => ({ label: input.labels?.[0]?.innerText, value: input.value, required: input.required, valid: input.checkValidity(), message: input.validationMessage })));
      throw new Error(`${fixture.type} UI-created record did not appear in the table; submittedName=${submittedName}; zone=${zone}; inputs=${JSON.stringify(inputs)}; dialog=${await dialog.innerText().catch(() => '<closed>')}; API failures=${JSON.stringify(browserApiFailures)}; body tail=${body}`, { cause: error });
    }
    const managed = (await restList(`${zonePath}/records`)).find(item =>
      item.name === fixture.name && item.rtype === fixture.type && item.rdata === fixture.rdata);
    assert.ok(managed, `${fixture.type} fixture was not returned by REST with its expected RDATA`);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === managed.id)?.rdata, fixture.rdata);
    const listed = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(listed.isError, false, listed.text);
    assert.equal(listed.value.items.find(item => item.id === managed.id)?.rdata, fixture.rdata);
    const deadline = Date.now() + 9000;
    let answers = [];
    while (Date.now() < deadline) {
      answers = await dnsRecord(fixture.name, fixture.code);
      if (answers.some(record => record.type === fixture.code && record.data.equals(fixture.wire))) break;
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.ok(answers.some(record => record.type === fixture.code && record.data.equals(fixture.wire)),
      `${fixture.type} wire RDATA mismatch: ${answers.map(record => `${record.type}:${record.data.toString('hex')}`).join(', ')}`);
    if (fixture.type === 'RT') {
      assert.deepEqual(answers.additional.map(record => record.type).sort((a, b) => a - b), [1, 19, 20],
        'RT additional processing must return A, X25, and ISDN, while excluding AAAA');
      const additionalByType = new Map(answers.additional.map(record => [record.type, record.data]));
      assert.deepEqual([...additionalByType.get(1)], [192, 0, 2, 211]);
      assert.deepEqual([...additionalByType.get(19)], [12, ...Buffer.from('311061700956')]);
      assert.deepEqual([...additionalByType.get(20)], [15, ...Buffer.from('150862028003217'), 3, ...Buffer.from('004')]);
      pass('RT authoritative additional processing returns in-zone A/X25/ISDN and excludes AAAA');
    }
    if (fixture.additionalOwner) {
      assert.deepEqual(answers.additional.map(record => record.type).sort((a, b) => a - b), [1, 28],
        `${fixture.type} processing must return both A and AAAA records`);
      assert.ok(answers.additional.every(record => record.owner === fixture.additionalOwner),
        `${fixture.type} processing returned address data for an unexpected owner`);
      pass(`${fixture.type} authoritative additional processing returns in-zone A and AAAA`);
    }
    digAuthoritativeRecord(fixture.name, fixture.type, fixture.code, fixture.registryType);
    if (fixture.type === 'CNAME') {
      const anyAnswers = await dnsRecord(fixture.name, 255);
      assert.ok(anyAnswers.some(record => record.type === 5 && record.data.equals(fixture.wire)),
        `ANY at a CNAME owner must preserve the CNAME RRset: ${anyAnswers.map(record => `${record.type}:${record.data.toString('hex')}`).join(', ')}`);
      pass('authoritative ANY at a CNAME owner returns the CNAME RRset');
    }
    if (['DS', 'DNSKEY', 'RRSIG'].includes(fixture.type)) {
      compose(['restart', '--timeout', '12', 'rdns'], 30000);
      const restartDeadline = Date.now() + 9000;
      let restored = false;
      while (Date.now() < restartDeadline) {
        try {
          const rows = (await restList(`${zonePath}/records`));
          const persisted = rows.find(item => item.name === fixture.name && item.rtype === fixture.type);
          const restoredAnswers = await dnsRecord(fixture.name, fixture.code);
          if (persisted?.rdata === fixture.rdata
              && restoredAnswers.some(record => record.type === fixture.code && record.data.equals(fixture.wire))) {
            restored = true;
            break;
          }
        } catch {
          // The API and DNS listener can need a short interval to return after restart.
        }
        await new Promise(resolve => setTimeout(resolve, 100));
      }
      assert.ok(restored, `${fixture.type} was not restored from PostgreSQL after server restart`);
      pass(`${fixture.type} survives an rDNS process restart and is served again from PostgreSQL`);
    }
    const fixtureRow = page.getByRole('row').filter({
      has: page.getByRole('rowheader', { name: fixture.name, exact: true }),
    }).filter({ hasText: fixture.rdata });
    await fixtureRow.getByRole('button', { name: `Edit ${fixture.name} ${fixture.type}` }).click();
    dialog = page.getByRole('dialog', { name: 'Edit record' });
    await dialog.getByLabel('TTL (seconds)').fill('301');
    await dialog.getByLabel('Record is active').uncheck();
    await dialog.getByRole('button', { name: 'Save record' }).click();
    await dialog.waitFor({ state: 'detached' });
    let surfaceRows = (await restList(`${zonePath}/records`));
    let uiUpdated = surfaceRows.find(item => item.id === managed.id);
    assert.equal(uiUpdated?.ttl, 301);
    assert.equal(uiUpdated?.active, false);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === managed.id)?.active, false);
    let shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.find(item => item.id === managed.id)?.ttl, 301);
    assert.equal(shared.value.items.find(item => item.id === managed.id)?.active, false);
    await fixtureRow.getByRole('button', { name: `Delete ${fixture.name} ${fixture.type}` }).click();
    await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
    await fixtureRow.waitFor({ state: 'detached' });
    assert.equal((await restList(`${zonePath}/records`)).some(item => item.id === managed.id), false);

    const apiName = `api-matrix-${fixture.type.toLowerCase()}.${zone}`;
    const apiRdata = fixture.type === 'NS' ? `api-ns.${zone}` : fixture.rdata;
    const apiCreated = await rest('POST', `${zonePath}/records`, {
      name: apiName, rtype: fixture.type, rclass: 'IN', ttl: 300, rdata: apiRdata, active: true,
    }, { etag: (await rest('GET', zonePath)).etag, expected: 201 });
    assert.equal(apiCreated.data.rdata, apiRdata);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === apiCreated.data.id)?.rdata, apiRdata);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.find(item => item.id === apiCreated.data.id)?.rdata, apiRdata);
    const apiPath = `${zonePath}/records/${apiCreated.data.id}`;
    const apiUpdated = await rest('PUT', apiPath, { active: false }, { etag: apiCreated.etag });
    assert.equal(apiUpdated.data.active, false);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === apiCreated.data.id)?.active, false);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.find(item => item.id === apiCreated.data.id)?.active, false);
    await rest('DELETE', `${apiPath}?confirm=${apiCreated.data.id}`, undefined, { etag: apiUpdated.etag, expected: 204 });
    assert.equal(cli(['records', 'list', zone, '--all']).items.some(item => item.id === apiCreated.data.id), false);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.some(item => item.id === apiCreated.data.id), false);

    const cliName = `cli-matrix-${fixture.type.toLowerCase()}.${zone}`;
    const cliRdata = fixture.type === 'NS' ? `cli-ns.${zone}` : fixture.rdata;
    const cliCreated = cli(['records', 'create', zone, '--name', cliName, '--type', fixture.type,
      '--rdata', cliRdata, '--ttl', '300']);
    assert.equal(cliCreated.rdata, cliRdata);
    let restRecord = (await restList(`${zonePath}/records`)).find(item => item.id === cliCreated.id);
    assert.equal(restRecord?.rdata, cliRdata);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.find(item => item.id === cliCreated.id)?.rdata, cliRdata);
    const cliUpdated = cli(['records', 'update', zone, String(cliCreated.id), '--active', 'false']);
    assert.equal(cliUpdated.active, false);
    restRecord = (await restList(`${zonePath}/records`)).find(item => item.id === cliCreated.id);
    assert.equal(restRecord?.active, false);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.find(item => item.id === cliCreated.id)?.active, false);
    cli(['records', 'delete', zone, String(cliCreated.id), '--yes']);
    assert.equal((await restList(`${zonePath}/records`)).some(item => item.id === cliCreated.id), false);
    shared = await mcp.call('dns_list_records', { zone, limit: 1000 });
    assert.equal(shared.value.items.some(item => item.id === cliCreated.id), false);

    const mcpName = `mcp-matrix-${fixture.type.toLowerCase()}.${zone}`;
    const mcpRdata = fixture.type === 'NS' ? `mcp-ns.${zone}` : fixture.rdata;
    const latestZone = (await mcp.call('dns_get_zone', { name: zone })).value;
    const mcpCreated = await mcp.call('dns_create_record', {
      zone, if_match: latestZone.etag, name: mcpName, rtype: fixture.type,
      rclass: 'IN', ttl: 300, rdata: mcpRdata, active: true,
    });
    assert.equal(mcpCreated.isError, false, mcpCreated.text);
    assert.equal(mcpCreated.value.rdata, mcpRdata);
    restRecord = (await restList(`${zonePath}/records`)).find(item => item.id === mcpCreated.value.id);
    assert.equal(restRecord?.rdata, mcpRdata);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === mcpCreated.value.id)?.rdata, mcpRdata);
    const mcpUpdated = await mcp.call('dns_update_record', {
      zone, id: mcpCreated.value.id, if_match: mcpCreated.value.etag, active: false,
    });
    assert.equal(mcpUpdated.isError, false, mcpUpdated.text);
    assert.equal(mcpUpdated.value.active, false);
    restRecord = (await restList(`${zonePath}/records`)).find(item => item.id === mcpCreated.value.id);
    assert.equal(restRecord?.active, false);
    assert.equal(cli(['records', 'list', zone, '--all']).items.find(item => item.id === mcpCreated.value.id)?.active, false);
    const mcpDeleted = await mcp.call('dns_delete_record', {
      zone, id: mcpCreated.value.id, confirm_id: mcpCreated.value.id, if_match: mcpUpdated.value.etag,
    });
    assert.equal(mcpDeleted.isError, false, mcpDeleted.text);
    assert.equal((await restList(`${zonePath}/records`)).some(item => item.id === mcpCreated.value.id), false);
    assert.equal(cli(['records', 'list', zone, '--all']).items.some(item => item.id === mcpCreated.value.id), false);

    pass(`${fixture.type} UI/REST/CLI/MCP create, read, update, deactivate, delete, and DNS wire parity`);
    if (fixture.multiString) pass('TXT with two character-strings (255 + 45 octets) is stored canonically and served with the exact wire bytes from UI, REST, CLI, and MCP');
    // REST, CLI, and MCP writes advance the zone ETag behind the UI's cache.
    // Reload before the next UI mutation so its If-Match uses the current revision.
    await page.reload({ waitUntil: 'networkidle' });
    await page.getByRole('heading', { name: zone }).waitFor();
  }
  await verifyInZoneCnameChase();
  await verifyDnameSubstitution();
  let currentEtag = (await rest('GET', zonePath)).etag;
  for (const covered of [
    { rtype: 'A', ttl: 300, rdata: '192.0.2.46' },
    { rtype: 'MX', ttl: 3600, rdata: `10 mail.${zone}` },
  ]) {
    const created = await rest('POST', `${zonePath}/records`, {
      name: rrsigOwner, rtype: covered.rtype, rclass: 'IN', ttl: covered.ttl,
      rdata: covered.rdata, active: true,
    }, { etag: currentEtag, expected: 201 });
    currentEtag = created.etag;
  }
  const firstSignature = await rest('POST', `${zonePath}/records`, {
    name: rrsigOwner, rtype: 'RRSIG', rclass: 'IN', ttl: 300,
    rdata: rrsigRdata, active: true,
  }, { etag: currentEtag, expected: 201 });
  const secondRrsig = `MX 15 ${rrsigLabels} 3600 20300101000000 20200101000000 38696 ${zone} AQIDBA==`;
  await rest('POST', `${zonePath}/records`, {
    name: rrsigOwner, rtype: 'RRSIG', rclass: 'IN', ttl: 3600,
    rdata: secondRrsig, active: true,
  }, { etag: firstSignature.etag, expected: 201 });
  const rrsigDeadline = Date.now() + 9000;
  let rrsigAnswers = [];
  while (Date.now() < rrsigDeadline) {
    rrsigAnswers = await dnsRecord(rrsigOwner, 46);
    if (rrsigAnswers.filter(record => record.type === 46).length === 2) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.deepEqual(rrsigAnswers.filter(record => record.type === 46).map(record => record.ttl).sort((a, b) => a - b), [300, 3600],
    'RRSIG records covering RRsets with distinct Original TTLs retain their individual wire TTLs');
  pass('RFC 4034 RRSIG RRset exception accepts and serves distinct covered-RRset TTLs');

  const cnameOwner = `alias.${zone}`;
  const cnameTarget = `target.${zone}`;
  const cnameRecord = await rest('POST', `${zonePath}/records`, {
    name: cnameOwner, rtype: 'CNAME', rclass: 'IN', ttl: 300, rdata: cnameTarget, active: true,
  }, { etag: (await rest('GET', zonePath)).etag, expected: 201 });
  const cnameSignature = `CNAME 15 ${cnameOwner.split('.').length} 300 20300101000000 20200101000000 38696 ${zone} AQIDBA==`;
  const signedCname = await rest('POST', `${zonePath}/records`, {
    name: cnameOwner, rtype: 'RRSIG', rclass: 'IN', ttl: 300, rdata: cnameSignature, active: true,
  }, { etag: cnameRecord.etag, expected: 201 });
  await rest('POST', `${zonePath}/records`, {
    name: cnameOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.63', active: true,
  }, { etag: signedCname.etag, expected: 409 });
  const cnameSignatureDeadline = Date.now() + 9000;
  let cnameSignatureAnswers = [];
  while (Date.now() < cnameSignatureDeadline) {
    cnameSignatureAnswers = await dnsRecord(cnameOwner, 46);
    if (cnameSignatureAnswers.some(record => record.type === 46)) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(cnameSignatureAnswers.some(record => record.type === 46),
    'authoritative service serves an RRSIG at the same owner as a CNAME');
  const cnameNsecWire = Buffer.concat([encodeDnsName(`next.${zone}`), Buffer.from([0, 1, 0x60])]);
  const cnameNsec = await rest('POST', `${zonePath}/records`, {
    name: cnameOwner, rtype: 'NSEC', rclass: 'IN', ttl: 300,
    rdata: `\\# ${cnameNsecWire.length} ${cnameNsecWire.toString('hex')}`, active: true,
  }, { etag: signedCname.etag, expected: 201 });
  const cnameNsecDeadline = Date.now() + 9000;
  let cnameNsecAnswers = [];
  while (Date.now() < cnameNsecDeadline) {
    cnameNsecAnswers = await dnsRecord(cnameOwner, 47);
    if (cnameNsecAnswers.some(record => record.type === 47)) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(cnameNsecAnswers.some(record => record.type === 47),
    'authoritative service serves an NSEC at the same owner as a CNAME');
  const signedCnameAnswers = await dnsRecord(cnameOwner, 5, { dnssecOk: true });
  assert.ok(signedCnameAnswers.some(record => record.type === 5)
    && signedCnameAnswers.some(record => record.type === 46),
  'DO query for the CNAME returns both the alias RR and its covering RRSIG');
  await rest('POST', `${zonePath}/records`, {
    name: cnameOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.63', active: true,
  }, { etag: cnameNsec.etag, expected: 409 });
  pass('RFC 4035 CNAME exception permits and serves RRSIG/NSEC while rejecting ordinary co-located data');

  const ttlOwner = `ttlset.${zone}`;
  const firstTtlRecord = await rest('POST', `${zonePath}/records`, {
    name: ttlOwner, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.61', active: true,
  }, { etag: (await rest('GET', zonePath)).etag, expected: 201 });
  await rest('POST', `${zonePath}/records`, {
    name: ttlOwner, rtype: 'A', rclass: 'IN', ttl: 301, rdata: '192.0.2.62', active: true,
  }, { etag: firstTtlRecord.etag, expected: 409 });
  const stagedTtlRecord = await rest('POST', `${zonePath}/records`, {
    name: ttlOwner, rtype: 'A', rclass: 'IN', ttl: 301, rdata: '192.0.2.62', active: false,
  }, { etag: firstTtlRecord.etag, expected: 201 });
  await rest('PUT', `${zonePath}/records/${stagedTtlRecord.data.id}`, { active: true },
    { etag: stagedTtlRecord.etag, expected: 409 });
  const activatedTtlRecord = await rest('PUT', `${zonePath}/records/${stagedTtlRecord.data.id}`, {
    ttl: 300, active: true,
  }, { etag: stagedTtlRecord.etag });
  assert.equal(activatedTtlRecord.data.active, true);
  const ttlDeadline = Date.now() + 9000;
  let ttlAnswers = [];
  while (Date.now() < ttlDeadline) {
    ttlAnswers = await dnsRecord(ttlOwner, 1);
    if (ttlAnswers.filter(record => record.type === 1).length === 2) break;
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.deepEqual(ttlAnswers.filter(record => record.type === 1).map(record => record.ttl), [300, 300],
    'ordinary active A RRsets preserve one TTL on every authoritative wire record');
  pass('RFC 2181 ordinary RRsets reject TTL mismatch, preserve inactive drafts, and serve a repaired consistent set');

  await page.reload({ waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: zone }).waitFor();
  await page.getByRole('button', { name: `Delete ${certName} CERT` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: certName }).waitFor({ state: 'detached' });
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === certName), false);

  const beforeSoa = (await rest('GET', zonePath)).data;
  await page.getByRole('button', { name: 'Edit SOA' }).click();
  dialog = page.getByRole('dialog', { name: 'Edit SOA' });
  await dialog.getByLabel('MNAME').fill(`ns2.${zone}`);
  await dialog.getByRole('button', { name: 'Save', exact: true }).click();
  await dialog.waitFor({ state: 'detached' });
  const afterSoa = (await rest('GET', zonePath)).data;
  assert.equal(afterSoa.soa_mname, `ns2.${zone}`);
  assert.equal(afterSoa.soa_serial, beforeSoa.soa_serial + 1);
  await page.locator('section').filter({ has: page.getByRole('heading', { name: 'SOA', exact: true }) })
    .getByText(`ns2.${zone}`, { exact: true }).waitFor();
  pass(`UI SOA update is visible in REST and auto-advances serial exactly once (${beforeSoa.soa_serial} -> ${afterSoa.soa_serial})`);

  await page.getByRole('button', { name: `Delete ${uiName} TXT` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: uiName }).waitFor({ state: 'detached' });
  assert.equal((await restList(`${zonePath}/records`)).some(item => item.name === uiName), false);
  pass('UI deletes its record; REST confirms removal');

  const cliRows = cli(['records', 'list', zone, '--all']).items;
  assert.equal(cliRows.find(item => item.id === mcpA.value.id)?.rdata, '192.0.2.21');
  const cliAUpdate = cli(['records', 'update', zone, String(mcpA.value.id), '--rdata', '192.0.2.22', '--active', 'false']);
  assert.equal(cliAUpdate.rdata, '192.0.2.22');
  assert.equal(cliAUpdate.active, false);
  const cliState = (await rest('GET', zonePath)).data;
  mcpZone = (await mcp.call('dns_get_zone', { name: zone })).value;
  const cliVisibleFromMcp = await mcp.call('dns_list_records', { zone, limit: 1000 });
  assert.equal(cliVisibleFromMcp.isError, false);
  assert.equal(cliVisibleFromMcp.value.items.find(item => item.id === mcpA.value.id)?.rdata, '192.0.2.22');
  assert.equal(cliVisibleFromMcp.value.items.find(item => item.id === mcpA.value.id)?.active, false);
  assert.ok(cliState.revision >= beforeSoa.revision);
  pass('CLI updates the MCP-created record; MCP and REST observe the same inactive revision');

  const mcpDelete = await mcp.call('dns_delete_record', {
    zone, id: mcpA.value.id, confirm_id: mcpA.value.id, if_match: cliVisibleFromMcp.value.etag,
  });
  assert.equal(mcpDelete.isError, false, mcpDelete.text);
  const mcpRecords = (await mcp.call('dns_list_records', { zone, limit: 1000 })).value.items;
  assert.equal(mcpRecords.some(item => item.id === mcpA.value.id), false);
  const recoveryZone = (await rest('GET', zonePath)).data;
  await rest('POST', `${zonePath}/records`, {
    name: `recovery.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.21', active: true,
  }, { etag: recoveryZone.etag, expected: 201 });
  await waitForAddress(`recovery.${zone}`, '192.0.2.21');
  await verifyCatalogRecovery();
  await verifyTransactionRollback();
  await verifyAuthoritativeDuringDatabaseOutage();
  await page.reload({ waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: zone }).waitFor();
  await page.getByRole('row').filter({ hasText: `ns1.${zone}` }).waitFor();
  await page.getByRole('row').filter({ hasText: `mcp.${zone}` }).waitFor({ state: 'detached' });
  pass('MCP deletes the shared record; REST and refreshed UI confirm removal');

  await page.getByRole('link', { name: 'All zones' }).click();
  await page.getByRole('button', { name: `Delete ${zone}` }).click();
  await page.getByRole('alertdialog', { name: 'Delete zone?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('link', { name: `Open ${zone}` }).waitFor({ state: 'detached' });
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  pass('UI deletes the shared zone; REST confirms absence from PostgreSQL');

  const cliZone = cli(['zones', 'create', zone, '--mname', `ns1.${zone}`, '--rname', `hostmaster.${zone}`]);
  zoneCreated = true;
  assert.equal(cliZone.name, zone);
  assert.equal((await rest('GET', zonePath)).data.active, false);
  cli(['zones', 'delete', zone, '--yes']);
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  pass('CLI zone create leaves an inactive draft; CLI delete is verified through REST on the same fixture name');

  const mcpZoneCreated = await mcp.call('dns_create_zone', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`,
  });
  assert.equal(mcpZoneCreated.isError, false, mcpZoneCreated.text);
  zoneCreated = true;
  assert.equal((await rest('GET', zonePath)).data.active, false, 'MCP create did not leave an inactive draft');
  const mcpZoneRead = (await mcp.call('dns_get_zone', { name: zone })).value;
  const mcpZonePatch = await mcp.call('dns_update_zone', {
    name: zone, if_match: mcpZoneRead.etag, soa_refresh: 1800,
  });
  assert.equal(mcpZonePatch.isError, false, mcpZonePatch.text);
  assert.equal((await rest('GET', zonePath)).data.soa_refresh, 1800);
  const mcpZoneDelete = await mcp.call('dns_delete_zone', {
    name: zone, confirm_name: zone, if_match: mcpZonePatch.value.etag,
  });
  assert.equal(mcpZoneDelete.isError, false, mcpZoneDelete.text);
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  pass('MCP zone create leaves an inactive draft; MCP read/update/delete is verified through REST on the same fixture name');

  await page.reload({ waitUntil: 'networkidle' });
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  await page.getByRole('button', { name: 'New zone' }).click();
  let createDialog = page.getByRole('dialog', { name: 'Create zone' });
  await createDialog.getByText('inactive draft').first().waitFor();
  await createDialog.getByLabel('Zone name').fill(zone);
  await createDialog.getByLabel('MNAME').fill(`ns1.${zone}`);
  await createDialog.getByLabel('RNAME').fill(`hostmaster.${zone}`);
  await createDialog.getByRole('button', { name: 'Create zone' }).click();
  zoneCreated = true;

  // UI-011: create opens the new draft on its checklist; every step is read back from the server.
  const onboarding = page.locator('[data-onboarding]');
  const step = id => onboarding.locator(`[data-step="${id}"]`);
  const shownSerial = async () => Number(await onboarding.locator('[data-onboarding-serial]').textContent());
  await page.getByRole('heading', { name: zone }).waitFor();
  await onboarding.waitFor();
  const draft = await rest('GET', zonePath);
  assert.equal(draft.data.active, false, 'UI create did not leave an inactive draft');
  assert.equal(await step('draft').getAttribute('data-state'), 'done');
  await page.waitForFunction(() => document.querySelector('[data-step="apex-ns"]')?.getAttribute('data-state') === 'pending');
  assert.equal(await onboarding.locator('[data-onboarding-state]').getAttribute('data-onboarding-state'), 'inactive');
  assert.equal(await shownSerial(), draft.data.soa_serial, 'checklist serial differs from the committed serial after create');

  const activationResponse = () => page.waitForResponse(response => response.request().method() === 'PATCH' && response.url().includes('/api/v1/zones/'));
  const [englishRefusal] = await Promise.all([activationResponse(), onboarding.getByRole('button', { name: 'Activate zone' }).click()]);
  const refusal = onboarding.locator('[role="alert"] [data-alert-message]');
  await refusal.waitFor();
  const refused = await rest('GET', zonePath);
  assert.equal(refused.data.active, false);
  assert.equal(refused.etag, draft.etag, 'a refused activation changed the zone');
  const serverRefusal = (await rest('PATCH', zonePath, { active: true }, { etag: refused.etag, expected: 409 })).data;
  assert.equal(serverRefusal.code, 'zone_requires_apex_ns');
  // The UI words the server's reason by its code and quotes the request ID of its own request (MGMT-025).
  const englishId = englishRefusal.headers()['x-request-id'];
  assert.match(englishId, /^[0-9a-f]{32}$/);
  assert.equal((await englishRefusal.json()).request_id, englishId);
  assert.equal(await refusal.textContent(),
    `The zone cannot be activated: add at least one active IN NS record at the zone apex. Request ID: ${englishId}`,
    'the UI did not show the server reason for refusing activation');

  // UI-005: the same refusal in the Italian UI reads in Italian, by its code, with the ID of the UI's own request.
  await page.evaluate(() => localStorage.setItem('rdns_locale', 'it'));
  await page.reload({ waitUntil: 'networkidle' });
  await onboarding.waitFor();
  const [italianRefusal] = await Promise.all([activationResponse(), onboarding.getByRole('button', { name: 'Attiva la zona' }).click()]);
  await refusal.waitFor();
  const italianId = italianRefusal.headers()['x-request-id'];
  assert.match(italianId, /^[0-9a-f]{32}$/);
  assert.notEqual(italianId, englishId);
  const italianBody = await italianRefusal.json();
  assert.equal(italianBody.code, 'zone_requires_apex_ns');
  assert.equal(italianBody.request_id, italianId);
  assert.equal(await refusal.textContent(),
    `La zona non può essere attivata: aggiungi almeno un record NS attivo, classe IN, all’apice della zona. ID richiesta: ${italianId}`);
  assert.equal(await onboarding.locator('[role="alert"] p').first().textContent(), 'Il server non ha attivato la zona');
  assert.doesNotMatch((await onboarding.textContent()) ?? '', /cannot be activated|zone apex|Request ID/);
  assert.equal((await rest('GET', zonePath)).etag, draft.etag, 'a refused activation changed the zone');
  pass('UI-005 MGMT-025 in the Italian UI a refused activation reads in Italian by its code zone_requires_apex_ns, with the request ID of the UI request that the server returned in X-Request-Id and in the body; the English UI shows the same refusal in English with its own request ID');
  await page.evaluate(() => localStorage.setItem('rdns_locale', 'en'));
  await page.reload({ waitUntil: 'networkidle' });
  await onboarding.waitFor();

  await onboarding.getByRole('button', { name: 'Add apex NS' }).click();
  const nsDialog = page.getByRole('dialog', { name: 'New record' });
  assert.equal(await nsDialog.getByLabel('Fully qualified name').inputValue(), zone);
  assert.equal(await nsDialog.getByLabel('Record type').inputValue(), 'NS');
  await nsDialog.getByLabel('Target').fill(`ns1.${zone}`);
  await nsDialog.getByRole('button', { name: 'Save record' }).click();
  await nsDialog.waitFor({ state: 'detached' });
  await page.waitForFunction(() => document.querySelector('[data-step="apex-ns"]')?.getAttribute('data-state') === 'done');
  const withNs = await rest('GET', zonePath);
  assert.ok(withNs.data.soa_serial > draft.data.soa_serial, 'adding the apex NS did not advance the serial');
  assert.equal(withNs.data.active, false);
  assert.equal(await onboarding.locator('[data-onboarding-state]').getAttribute('data-onboarding-state'), 'inactive');
  await page.waitForFunction(serial => Number(document.querySelector('[data-onboarding-serial]')?.textContent) === serial, withNs.data.soa_serial);
  assert.equal(await refusal.count(), 0, 'the refused activation reason survived a successful step');
  assert.ok((await restList(`${zonePath}/records`)).some(record => record.rtype === 'NS' && record.name === zone && record.active));

  await onboarding.getByRole('button', { name: 'Activate zone' }).click();
  await onboarding.waitFor({ state: 'detached' });
  const active = await rest('GET', zonePath);
  assert.equal(active.data.active, true, 'UI activation did not reach the server');
  assert.equal(await page.locator('[data-zone-state]').getAttribute('data-zone-state'), 'active');
  assert.equal(Number(await page.locator('[data-soa-field="soa_serial"]').textContent()), active.data.soa_serial);
  pass('UI-011 UI creates an inactive draft, guides the apex NS, shows the exact refused activation reason, and shows serving state and committed serial read back after each step');

  // VER-001: on the UI-created active zone, create/read/filter/update/deactivate/reactivate/delete
  // multiple record types through the UI and verify DNS wire effects at each transition.
  const uiAName = `ver001-web.${zone}`;
  const uiTxtName = `ver001-note.${zone}`;
  await page.getByRole('button', { name: 'New record' }).click();
  let verDialog = page.getByRole('dialog', { name: 'New record' });
  await verDialog.getByLabel('Fully qualified name').fill(uiAName);
  await verDialog.getByLabel('Record type').fill('A');
  await verDialog.getByLabel('TTL (seconds)').fill('300');
  await verDialog.getByLabel('Address').fill('192.0.2.91');
  await verDialog.getByRole('button', { name: 'Save record' }).click();
  await verDialog.waitFor({ state: 'detached' });
  await waitForAddress(uiAName, '192.0.2.91');

  await page.getByRole('button', { name: 'New record' }).click();
  verDialog = page.getByRole('dialog', { name: 'New record' });
  await verDialog.getByLabel('Fully qualified name').fill(uiTxtName);
  await verDialog.getByLabel('Record type').fill('TXT');
  await verDialog.getByLabel('TTL (seconds)').fill('300');
  await verDialog.getByLabel('Text').fill('ver001=live');
  await verDialog.getByRole('button', { name: 'Save record' }).click();
  await verDialog.waitFor({ state: 'detached' });
  // The dialog closes before the listing is read again. Wait for the TXT row,
  // so the search below must remove a row that is shown: otherwise the wait
  // for it to detach passes before the reload lands, and the reload then
  // shows it under a search whose debounce has not fired yet.
  await page.getByRole('row').filter({ hasText: uiTxtName }).waitFor();

  const verSearch = page.getByPlaceholder('Search name, type, class, or value…');
  await verSearch.fill('ver001-web');
  await page.getByRole('row').filter({ hasText: uiTxtName }).waitFor({ state: 'detached' });
  await page.getByRole('row').filter({ hasText: uiAName }).getByText('192.0.2.91', { exact: true }).waitFor();
  assert.equal(await page.getByRole('row').filter({ hasText: uiTxtName }).count(), 0, 'VER-001 filter did not narrow records');
  await page.getByRole('button', { name: `Edit ${uiAName} A` }).click();
  verDialog = page.getByRole('dialog', { name: 'Edit record' });
  await verDialog.getByLabel('Address').fill('192.0.2.92');
  await verDialog.getByLabel('Record is active').uncheck();
  await verDialog.getByRole('button', { name: 'Save record' }).click();
  await verDialog.waitFor({ state: 'detached' });
  await page.getByRole('row').filter({ hasText: uiAName }).locator('[data-state-label="inactive"]').waitFor();
  await waitForNoAddress(uiAName, '192.0.2.91');
  await waitForNoAddress(uiAName, '192.0.2.92');

  await page.getByRole('button', { name: `Edit ${uiAName} A` }).click();
  verDialog = page.getByRole('dialog', { name: 'Edit record' });
  await verDialog.getByLabel('Record is active').check();
  await verDialog.getByRole('button', { name: 'Save record' }).click();
  await verDialog.waitFor({ state: 'detached' });
  await page.getByRole('row').filter({ hasText: uiAName }).locator('[data-state-label="active"]').waitFor();
  await waitForAddress(uiAName, '192.0.2.92');

  await page.getByRole('button', { name: `Delete ${uiAName} A` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: uiAName }).waitFor({ state: 'detached' });
  await waitForNoAddress(uiAName, '192.0.2.92');
  await page.getByRole('button', { name: 'Clear filters' }).click();
  await page.getByRole('row').filter({ hasText: uiTxtName }).waitFor();
  await page.getByRole('button', { name: `Delete ${uiTxtName} TXT` }).click();
  await page.getByRole('alertdialog', { name: 'Delete record?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('row').filter({ hasText: uiTxtName }).waitFor({ state: 'detached' });

  await page.getByRole('link', { name: 'All zones' }).click();
  await page.getByRole('button', { name: 'New zone' }).click();
  createDialog = page.getByRole('dialog', { name: 'Create zone' });
  await createDialog.getByLabel('Zone name').fill(zone);
  await createDialog.getByLabel('MNAME').fill(`ns1.${zone}`);
  await createDialog.getByLabel('RNAME').fill(`hostmaster.${zone}`);
  await createDialog.getByRole('button', { name: 'Create zone' }).click();
  const nameInput = createDialog.getByLabel('Zone name');
  await page.waitForFunction(() => document.querySelector('[role="dialog"] input[aria-invalid="true"]') !== null);
  assert.equal(await nameInput.getAttribute('aria-invalid'), 'true');
  assert.equal(await page.locator(`#${await nameInput.getAttribute('aria-describedby')}`).textContent(), 'A zone with this name already exists.');
  assert.equal(await nameInput.inputValue(), zone);
  await createDialog.getByRole('button', { name: 'Cancel' }).click();
  pass('UI shows a duplicate zone name under the name field with the draft kept');

  await page.getByRole('button', { name: `Delete ${zone}` }).click();
  await page.getByRole('alertdialog', { name: 'Delete zone?' }).getByRole('button', { name: 'Delete' }).click();
  await page.getByRole('link', { name: `Open ${zone}` }).waitFor({ state: 'detached' });
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  pass('UI zone create/delete is verified through REST on the same fixture name');

  await verifyServerTables();
  await verifyImportPreviewTable();

  // VER-001: exercise live UI Sign out, verify token cleared and auth gate enforced, then re-authenticate.
  await page.getByRole('button', { name: 'Sign out' }).click();
  await page.getByLabel('Bearer token').waitFor();
  assert.equal(await page.evaluate(() => sessionStorage.getItem('rdns_api_token')), null, 'VER-001 Sign out did not clear sessionStorage token');
  await page.goto(`${uiUrl}/zones`, { waitUntil: 'networkidle' });
  await page.getByLabel('Bearer token').waitFor();
  assert.equal(await page.locator('[data-zone-name]').count(), 0, 'VER-001 logged-out /zones rendered zone rows');
  const loggedOutApiStatus = await page.evaluate(async () => (await fetch('/api/v1/zones')).status);
  assert.equal(loggedOutApiStatus, 401, `UI-001 logged-out /api/v1/zones must return 401, got ${loggedOutApiStatus}`);
  await page.getByLabel('Bearer token').fill(token);
  await page.getByRole('button', { name: 'Sign in' }).click();
  await page.getByRole('heading', { name: 'DNS zones' }).waitFor();
  assert.equal(await page.evaluate(() => sessionStorage.getItem('rdns_api_token')), token, 'VER-001 re-login did not restore sessionStorage token');
  pass('VER-001 live UI auth gate, logout/re-login, inactive zone creation, apex NS, activation, multi-type create/read/filter/update/deactivate/reactivate/delete, invalid input, and DB/catalog/wire effects');

  await verifyNormalizedThreeSurfaceParity();

  const refusedActiveCreate = await rest('POST', '/api/v1/zones', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`, active: true,
  }, { expected: 409 });
  assert.match(refusedActiveCreate.data.error, /inactive drafts/);
  await rest('GET', zonePath, undefined, { expected: 404 });
  const apiRecreated = await rest('POST', '/api/v1/zones', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`,
  }, { expected: 201 });
  zoneCreated = true;
  assert.equal(apiRecreated.data.active, false, 'REST create without active did not default to an inactive draft');
  const apiRecreatedRead = (await rest('GET', zonePath)).data;
  const apiRecreatedUpdate = await rest('PATCH', zonePath, { soa_retry: 1200 }, { etag: apiRecreatedRead.etag });
  assert.equal(apiRecreatedUpdate.data.soa_retry, 1200);
  await rest('DELETE', `${zonePath}?confirm=${zoneSegment}`, undefined, { etag: apiRecreatedUpdate.etag, expected: 204 });
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  assert.ok(apiRecreated.etag);
  pass('REST zone create defaults to an inactive draft and refuses an active create without writing; read/update/delete is independently verified on the same fixture name');

  const u32Max = 0xffff_ffff;
  const soaBoundary = await rest('POST', '/api/v1/zones', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`,
    soa_serial: u32Max - 1, soa_refresh: u32Max, soa_retry: u32Max,
    soa_expire: u32Max, soa_minimum: u32Max, soa_ttl: 0x7fff_ffff, active: false,
  }, { expected: 201 });
  zoneCreated = true;
  assert.equal(soaBoundary.data.soa_serial, u32Max - 1);
  const boundaryRead = (await rest('GET', zonePath)).data;
  assert.equal(boundaryRead.soa_serial, u32Max - 1);
  for (const field of ['soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum']) {
    assert.equal(boundaryRead[field], u32Max, `REST did not preserve ${field} at UINT32_MAX`);
  }
  assert.equal(boundaryRead.soa_ttl, 0x7fff_ffff, 'REST did not preserve the RFC 2181 maximum SOA TTL');
  const boundaryCliWrite = cli(['zones', 'update', zone, '--refresh', String(u32Max)]);
  assert.equal(boundaryCliWrite.soa_refresh, u32Max, 'CLI narrowed the UINT32_MAX SOA timer');
  const boundaryCli = cli(['zones', 'get', zone]);
  const boundaryMcp = (await mcp.call('dns_get_zone', { name: zone })).value;
  for (const view of [boundaryCli, boundaryMcp]) {
    assert.equal(view.soa_serial, u32Max - 1);
    assert.equal(view.soa_refresh, u32Max);
    assert.equal(view.soa_retry, u32Max);
    assert.equal(view.soa_expire, u32Max);
    assert.equal(view.soa_minimum, u32Max);
    assert.equal(view.soa_ttl, 0x7fff_ffff);
  }
  await rest('POST', `${zonePath}/records`, {
    name: zone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: `ns1.${zone}`, active: true,
  }, { etag: boundaryRead.etag, expected: 201 });
  assert.equal((await rest('GET', zonePath)).data.soa_serial, u32Max,
    'record commit did not advance the serial to UINT32_MAX');
  const activateBoundary = await rest('PATCH', zonePath, { active: true }, {
    etag: (await rest('GET', zonePath)).etag,
  });
  assert.equal(activateBoundary.data.soa_serial, u32Max);
  let soaAnswer;
  let soaAuthority = false;
  const soaDeadline = Date.now() + 9000;
  while (Date.now() < soaDeadline && (!soaAnswer || !soaAuthority)) {
    const response = await dnsRecord(zone, 6, { allowNonAuthoritative: true });
    soaAnswer = response.find(record => record.type === 6);
    soaAuthority = response.authoritative;
    if (!soaAnswer || !soaAuthority) await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(soaAnswer && soaAuthority, 'boundary SOA was not published authoritatively before the 9-second bound');
  assert.equal(soaAnswer.ttl, 0x7fff_ffff);
  let soaOffset = skipDnsName(soaAnswer.data, 0);
  soaOffset = skipDnsName(soaAnswer.data, soaOffset);
  assert.deepEqual(Array.from({ length: 5 }, (_, index) => soaAnswer.data.readUInt32BE(soaOffset + index * 4)),
    [u32Max, u32Max, u32Max, u32Max, u32Max], 'DNS wire narrowed an unsigned SOA value');

  for (const [index, field] of ['soa_refresh', 'soa_retry', 'soa_expire', 'soa_minimum', 'soa_ttl'].entries()) {
    const zeroValue = await rest('PATCH', zonePath, { [field]: 0 }, {
      etag: (await rest('GET', zonePath)).etag,
    });
    assert.equal(zeroValue.data[field], 0, field + ' did not preserve the zero boundary');
    assert.equal(zeroValue.data.soa_serial, index, 'RFC 1982 automatic serial progression/wrap was incorrect');
  }
  const zeroWireDeadline = Date.now() + 9000;
  let zeroWireSoa;
  while (Date.now() < zeroWireDeadline) {
    const response = await dnsRecord(zone, 6, { allowNonAuthoritative: true });
    const record = response.find(item => item.type === 6);
    if (response.authoritative && record?.ttl === 0) {
      let offset = skipDnsName(record.data, 0);
      offset = skipDnsName(record.data, offset);
      const fields = Array.from({ length: 5 }, (_, index) => record.data.readUInt32BE(offset + index * 4));
      if (fields[0] === 4 && fields.slice(1).every(value => value === 0)) {
        zeroWireSoa = { record, fields };
        break;
      }
    }
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.ok(zeroWireSoa, 'zero SOA boundaries were not published on the authoritative DNS wire');

  const invalidInputs = [
    ['soa_serial', u32Max + 1], ['soa_serial', -1],
    ['soa_refresh', u32Max + 1], ['soa_refresh', -1],
    ['soa_retry', u32Max + 1], ['soa_retry', -1],
    ['soa_expire', u32Max + 1], ['soa_expire', -1],
    ['soa_minimum', u32Max + 1], ['soa_minimum', -1],
    ['soa_ttl', 0x8000_0000], ['soa_ttl', -1],
  ];
  for (const [field, value] of invalidInputs) {
    const current = await rest('GET', zonePath);
    if (field === 'soa_ttl' && value > 0x7fff_ffff) {
      const response = await fetch(apiUrl + zonePath, {
        method: 'PATCH',
        headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json', 'If-Match': current.etag },
        body: JSON.stringify({ [field]: value }),
      });
      const body = await response.json();
      assert.equal(response.status, 422, 'SOA TTL above RFC 2181 maximum was not rejected during typed decoding');
      // MGMT-025: the typed-decoding rejection is a JSON error naming the field, not axum's plain text.
      assert.equal(body.code, 'invalid_field_value');
      assert.equal(body.field, 'soa_ttl');
      assert.equal(body.request_id, response.headers.get('x-request-id'));
    } else {
      const invalid = await rest('PATCH', zonePath, { [field]: value }, { etag: current.etag, expected: 400 });
      assert.ok(invalid.data.error, field + ' invalid boundary lacked an actionable error');
    }
  }
  const unchangedAfterInvalid = (await rest('GET', zonePath)).data;
  assert.equal(unchangedAfterInvalid.soa_serial, 4);
  assert.equal(unchangedAfterInvalid.soa_refresh, 0);
  assert.equal(unchangedAfterInvalid.soa_retry, 0);
  assert.equal(unchangedAfterInvalid.soa_expire, 0);
  assert.equal(unchangedAfterInvalid.soa_minimum, 0);
  assert.equal(unchangedAfterInvalid.soa_ttl, 0);
  await rest('DELETE', `${zonePath}?confirm=${zoneSegment}`, undefined, {
    etag: (await rest('GET', zonePath)).etag, expected: 204,
  });
  zoneCreated = false;
  pass('AUTH-011 preserves SOA UINT32 boundaries through REST/CLI/MCP/PostgreSQL/DNS wire, rejects overflow, and wraps serial per RFC 1982');

  const capacityZone = await rest('POST', '/api/v1/zones', {
    name: zone, soa_mname: `ns1.${zone}`, soa_rname: `hostmaster.${zone}`, active: false,
  }, { expected: 201 });
  zoneCreated = true;
  await rest('POST', `${zonePath}/records`, {
    name: zone, rtype: 'NS', rclass: 'IN', ttl: 300, rdata: `ns1.${zone}`, active: true,
  }, { etag: capacityZone.etag, expected: 201 });
  let capacityRevision = (await rest('GET', zonePath)).etag;
  await rest('POST', `${zonePath}/records`, {
    name: `capacity.${zone}`, rtype: 'A', rclass: 'IN', ttl: 300, rdata: '192.0.2.242', active: true,
  }, { etag: capacityRevision, expected: 201 });
  capacityRevision = (await rest('GET', zonePath)).etag;
  await rest('PATCH', zonePath, { active: true }, { etag: capacityRevision });
  const tcpPeers = [];
  try {
    // Establish the whole cohort together. Building it in waves can let the
    // earliest peers hit the listener's 10-second idle timeout before the
    // final wave is ready on a slower local Docker host.
    tcpPeers.push(...await Promise.all(Array.from({ length: 512 }, () => connectIdleTcp())));
    // Acceptance consumes per-IP rate-limit tokens; let the configured bucket
    // refill before issuing the 512 DNS queries on those held connections.
    await new Promise(resolve => setTimeout(resolve, 1100));
    // Keep every accepted connection active while the cohort is queried and
    // the 513th peer is tested. Under a loaded Docker host, the first answers
    // can otherwise sit idle long enough to hit the server's 10-second timeout
    // before the final response arrives, silently releasing capacity permits.
    let keepCapacityPeersActive = true;
    let readyPeers = 0;
    let firstCapacityResponseAt = 0;
    let capacityKeepAliveError;
    let resolveCapacityPeersReady;
    const capacityPeersReady = new Promise(resolve => {
      resolveCapacityPeersReady = resolve;
    });
    const capacityKeepAliveLoops = tcpPeers.map((socket, index) => (async () => {
      let queryId = 1000 + (index * 32);
      let firstResponse = true;
      while (keepCapacityPeersActive) {
        const response = await tcpDnsQuery(socket, `capacity.${zone}`, queryId++);
        assert.ok(response.includes(Buffer.from([192, 0, 2, 242])),
          'an accepted TCP client did not receive the authoritative A RDATA');
        if (firstResponse) {
          firstResponse = false;
          firstCapacityResponseAt = firstCapacityResponseAt || Date.now();
          readyPeers++;
          if (readyPeers === 512) resolveCapacityPeersReady();
        }
        await new Promise(resolve => setTimeout(resolve, 1000));
      }
    })().catch(error => {
      capacityKeepAliveError ??= error;
      keepCapacityPeersActive = false;
      resolveCapacityPeersReady();
    }));
    await capacityPeersReady;
    if (capacityKeepAliveError) throw capacityKeepAliveError;
    const capacityRejected = await waitForTcpCapacityRejection(`capacity.${zone}`);
    keepCapacityPeersActive = false;
    await Promise.all(capacityKeepAliveLoops);
    if (capacityKeepAliveError) throw capacityKeepAliveError;
    assert.equal(readyPeers, 512);
    assert.equal(capacityRejected, true,
      'the 513th TCP client received a DNS response while all 512 permits were held');
    assert.ok(firstCapacityResponseAt > 0, 'no accepted TCP peer completed its first query');
  } finally {
    await Promise.all(tcpPeers.map(socket => new Promise(resolve => {
      if (socket.destroyed) return resolve();
      socket.once('close', resolve);
      socket.destroy();
    })));
  }
  await new Promise(resolve => setTimeout(resolve, 100));
  const recoveredTcpPeer = await connectIdleTcp();
  try {
    const recoveryResponse = await tcpDnsQuery(recoveredTcpPeer, `capacity.${zone}`, 513);
    assert.ok(recoveryResponse.includes(Buffer.from([192, 0, 2, 242])),
      'TCP listener did not serve a query after the 512 held clients disconnected');
  } finally {
    await new Promise(resolve => {
      if (recoveredTcpPeer.destroyed) return resolve();
      recoveredTcpPeer.once('close', resolve);
      recoveredTcpPeer.destroy();
    });
  }
  const capacityZoneEtag = (await rest('GET', zonePath)).etag;
  await rest('DELETE', `${zonePath}?confirm=${zoneSegment}`, undefined, { etag: capacityZoneEtag, expected: 204 });
  zoneCreated = false;
  await rest('GET', zonePath, undefined, { expected: 404 });
  await assertZoneAbsentFromDbAndCatalog(zone);
  pass('VER-003 cleanup runs on failure and post-delete verification proves zero fixture rows remain in PostgreSQL or the authoritative DNS catalog');
  pass('TCP listener serves 512 held concurrent clients, withholds DNS from client 513, and recovers after disconnect');

  assert.deepEqual(browserErrors, [], `browser/5xx errors: ${browserErrors.join('; ')}`);
  pass('all four interfaces completed against one disposable PostgreSQL fixture');
} catch (error) {
  mainFailed = true;
  throw error;
} finally {
  if (zoneCreated) await cleanupZone({ strict: !mainFailed });
  if (browser) await browser.close();
  await mcp.close();
}
