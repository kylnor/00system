'use strict';

const { test: nodeTest } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const http = require('node:http');
const net = require('node:net');
const { createHash, generateKeyPairSync, sign } = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');

// The gateway does not run on native Windows; tests/windows.test.cjs covers the refusal.
const test = process.platform === 'win32'
  ? (name, ...rest) => nodeTest(name, { skip: 'not supported on native Windows' }, rest.at(-1))
  : nodeTest;

process.umask(0o077);

const repo = path.resolve(__dirname, '..');
const { Client } = require('@modelcontextprotocol/sdk/client/index.js');
const { StreamableHTTPClientTransport } = require('@modelcontextprotocol/sdk/client/streamableHttp.js');
const { StdioClientTransport } = require('@modelcontextprotocol/sdk/client/stdio.js');
const { createVault } = require('../lib/vault/store');
const { once } = require('node:events');
const { seedProbeVault, SYNTHETIC_MARKER_RELATIVE } = require('../lib/gateway/probe-vault');
const { createGatewayServer } = require('../lib/gateway/server');
const { revokeInState, revokeVaultCaller, atomicWriteJson } = require('../lib/gateway/revocation');
const { buildSandboxArgs, gatewayPaths, spawnSandboxedGateway, CLEAN_SANDBOX_ENV } = require('../lib/gateway/sandbox');
const {
  createCloudflareClient,
  deployProbeResources,
  createProbeDns,
  revokeEdgeTokens,
  teardownProbeResources,
  validateLoopbackOriginUrl,
} = require('../lib/gateway/cloudflare');
const { initialize } = require('../lib/vault/files');

const [nodeMajor, nodeMinor] = process.versions.node.split('.').map(Number);
const supported = (nodeMajor > 22 || (nodeMajor === 22 && nodeMinor >= 13)) && process.platform !== 'win32';
const hasBwrap = supported && process.platform === 'linux' &&
  spawnSync('bwrap', ['--ro-bind', '/usr', '/usr', '--ro-bind', '/lib', '/lib', '--ro-bind', '/lib64', '/lib64', '--', '/usr/bin/true']).status === 0;

function makeTempWorkspace(t) {
  const top = fs.mkdtempSync('/tmp/00system-gateway-test-');
  fs.chmodSync(top, 0o700);
  t.after(() => fs.rmSync(top, { recursive: true, force: true }));
  return {
    top,
    vaultRoot: path.join(top, 'vault'),
    stateDir: path.join(top, 'state'),
  };
}

function makeRsaJwks(kid = 'test-kid-1') {
  const pair = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const jwk = pair.publicKey.export({ format: 'jwk' });
  jwk.kid = kid;
  jwk.alg = 'RS256';
  jwk.use = 'sig';
  return {
    kid,
    privateKey: pair.privateKey,
    publicKey: pair.publicKey,
    jwks: { keys: [jwk] },
  };
}

function signAccessJwt(claims, privateKey, headerOverrides = {}) {
  const header = { alg: 'RS256', typ: 'JWT', kid: 'test-kid-1', ...headerOverrides };
  const h = Buffer.from(JSON.stringify(header)).toString('base64url');
  const p = Buffer.from(JSON.stringify(claims)).toString('base64url');
  const sig = sign('RSA-SHA256', Buffer.from(`${h}.${p}`, 'ascii'), privateKey).toString('base64url');
  return `${h}.${p}.${sig}`;
}

function snapshotTree(root) {
  const out = new Map();
  function walk(dir, rel) {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      const nextRel = rel ? `${rel}/${entry.name}` : entry.name;
      if (entry.isDirectory()) walk(full, nextRel);
      else if (entry.isFile()) {
        out.set(nextRel, createHash('sha256').update(fs.readFileSync(full)).digest('hex'));
      }
    }
  }
  walk(root, '');
  return out;
}

function validClaims(overrides = {}) {
  const nowSec = Math.floor(Date.now() / 1000);
  return {
    iss: 'https://example.cloudflareaccess.com',
    aud: ['test-aud-123'],
    email: 'owner@example.com',
    sub: 'example-user-1',
    type: 'app',
    iat: nowSec - 10,
    nbf: nowSec - 10,
    exp: nowSec + 300,
    ...overrides,
  };
}

async function rawMcpPost(port, { headers = {}, body = {} } = {}) {
  const response = await fetch(`http://127.0.0.1:${port}/mcp`, {
    method: 'POST',
    headers: {
      accept: 'application/json, text/event-stream',
      'content-type': 'application/json',
      ...headers,
    },
    body: JSON.stringify(body),
  });
  return { status: response.status, text: await response.text(), headers: response.headers };
}

test('RP-01, RP-02, RP-03, RP-04: authenticated readback, unauthenticated denial, immediate revocation, and write refusal', { skip: !supported }, async t => {
  const { vaultRoot, stateDir } = makeTempWorkspace(t);
  const seeded = await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key = makeRsaJwks('test-kid-1');
  const otherKey = makeRsaJwks('other-kid');

  const gateway = createGatewayServer({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'test-aud-123',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    staticJwks: key.jwks,
  });
  const { port } = await gateway.start();
  t.after(() => gateway.stop());

  const jwt = signAccessJwt(validClaims(), key.privateKey);
  const mcpUrl = new URL(`http://127.0.0.1:${port}/mcp`);

  // RP-01: Authenticated Streamable HTTP MCP session reads synthetic records with id, version, exact quote.
  const client = new Client({ name: 'chatgpt-probe-test', version: '1.0.0' });
  const transport = new StreamableHTTPClientTransport(mcpUrl, {
    requestInit: {
      headers: { 'cf-access-jwt-assertion': jwt },
    },
  });
  t.after(() => client.close().catch(() => {}));
  await client.connect(transport);

  const tools = await client.listTools();
  const stdio = new Client({ name: 'stdio-parity-test', version: '1.0.0' });
  await stdio.connect(new StdioClientTransport({
    command: process.execPath,
    args: [path.join(repo, 'index.js'), 'memory', 'stdio', '--root', vaultRoot, '--caller', 'remote-chatgpt'],
  }));
  t.after(() => stdio.close());
  const localTools = (await stdio.listTools()).tools;
  assert.deepEqual(tools.tools, localTools.filter(tool => tool.name !== 'recall_log'));
  for (const request of [
    { name: 'orient', arguments: { project: 'fxorrery' } },
    { name: 'recall_search', arguments: { query: 'quillfern' } },
    { name: 'recall_read', arguments: { id: seeded.records.R1.id } },
    { name: 'recall_read', arguments: { unexpected_private_field: 'do not echo' } },
  ]) {
    assert.deepEqual(await client.callTool(request), await stdio.callTool(request));
  }
  const toolNames = tools.tools.map(item => item.name).sort();
  assert.deepEqual(toolNames, ['orient', 'recall_read', 'recall_search']);
  for (const tool of tools.tools) {
    assert.equal(tool.annotations?.readOnlyHint, true);
    assert.equal(tool.annotations?.destructiveHint, false);
  }

  const orientRes = await client.callTool({ name: 'orient', arguments: { project: 'fxorrery' } });
  assert.equal(orientRes.isError, undefined);
  const orientData = JSON.parse(orientRes.content[0].text);
  assert.equal(orientData.synth, 'maple');
  assert.deepEqual(orientData.evidence.map(item => item.id), ['fx-orrery-ruling']);

  const searchR1 = JSON.parse((await client.callTool({
    name: 'recall_search',
    arguments: { query: 'quillfern', scope: 'sources' },
  })).content[0].text);
  assert.equal(searchR1.state, 'matched');
  assert.equal(searchR1.results.length, 1);
  assert.equal(searchR1.results[0].id, seeded.records.R1.id);
  assert.equal(searchR1.results[0].version, seeded.records.R1.version);

  const readR1 = JSON.parse((await client.callTool({
    name: 'recall_read',
    arguments: {
      id: searchR1.results[0].id,
      version: searchR1.results[0].version,
      start_line: searchR1.results[0].start_line,
      end_line: searchR1.results[0].end_line,
    },
  })).content[0].text);
  assert.equal(readR1.id, seeded.records.R1.id);
  assert.equal(readR1.version, seeded.records.R1.version);
  assert.equal(readR1.quote, 'The orrery uses a quillfern gear.');

  const searchA1 = JSON.parse((await client.callTool({
    name: 'recall_search',
    arguments: { query: 'tinwhistle', scope: 'atlas', kind: 'decision' },
  })).content[0].text);
  assert.equal(searchA1.results[0].id, 'fx-orrery-ruling');
  const readA1 = JSON.parse((await client.callTool({
    name: 'recall_read',
    arguments: {
      id: searchA1.results[0].id,
      version: searchA1.results[0].version,
      start_line: searchA1.results[0].start_line,
      end_line: searchA1.results[0].end_line,
    },
  })).content[0].text);
  assert.equal(readA1.id, seeded.records.A1.id);
  assert.equal(readA1.version, seeded.records.A1.version);
  assert.equal(readA1.quote, seeded.records.A1.quote);

  // RP-04: Write attempts are refused and EVERY vault file and sha256 is unchanged.
  const beforeFiles = snapshotTree(vaultRoot);
  const rpcWrite = await rawMcpPost(port, {
    headers: { 'cf-access-jwt-assertion': jwt },
    body: {
      jsonrpc: '2.0',
      id: 99,
      method: 'tools/call',
      params: {
        name: 'recall_log',
        arguments: { key: 'probe:forged', kind: 'note', title: 'Forged', body: 'Should never be written.' },
      },
    },
  });
  assert.equal(JSON.parse(rpcWrite.text).result.isError, true);
  assert.match(rpcWrite.text, /Unknown tool/);
  assert.ok(!rpcWrite.text.includes('committed'));

  for (const method of ['PUT', 'PATCH', 'DELETE', 'GET']) {
    const res = await fetch(`http://127.0.0.1:${port}/mcp`, {
      method,
      headers: { 'cf-access-jwt-assertion': jwt },
    });
    assert.equal(res.status, 405, `Expected 405 for ${method}`);
  }

  const afterFiles = snapshotTree(vaultRoot);
  assert.deepEqual([...afterFiles.entries()], [...beforeFiles.entries()]);

  // RP-02: Missing, tampered, wrong-key, wrong-issuer, wrong-audience, expired, non-allowlisted identities return no content.
  const canaries = ['quillfern', 'brassmoth', 'tinwhistle', 'fx-orrery-ruling'];
  const badCases = [
    { name: 'missing header', headers: {}, expectedStatus: 401 },
    { name: 'malformed token', headers: { 'cf-access-jwt-assertion': 'not-a-jwt' }, expectedStatus: 401 },
    {
      name: 'alg none',
      headers: {
        'cf-access-jwt-assertion': `${Buffer.from(JSON.stringify({ alg: 'none', kid: 'test-kid-1' })).toString('base64url')}.${Buffer.from(JSON.stringify(validClaims())).toString('base64url')}.AAAA`,
      },
      expectedStatus: 401,
    },
    { name: 'wrong signing key', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims(), otherKey.privateKey) }, expectedStatus: 401 },
    { name: 'unknown kid', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims(), otherKey.privateKey, { kid: 'other-kid' }) }, expectedStatus: 401 },
    { name: 'wrong issuer', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ iss: 'https://other-example.cloudflareaccess.com' }), key.privateKey) }, expectedStatus: 401 },
    { name: 'wrong audience', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ aud: ['wrong-aud'] }), key.privateKey) }, expectedStatus: 401 },
    { name: 'expired token', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ exp: Math.floor(Date.now() / 1000) - 5 }), key.privateKey) }, expectedStatus: 401 },
    { name: 'future nbf', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ nbf: Math.floor(Date.now() / 1000) + 120 }), key.privateKey) }, expectedStatus: 401 },
    { name: 'missing iat', headers: { 'cf-access-jwt-assertion': signAccessJwt({ ...validClaims(), iat: undefined }, key.privateKey) }, expectedStatus: 401 },
    { name: 'missing token type', headers: { 'cf-access-jwt-assertion': signAccessJwt({ ...validClaims(), type: undefined }, key.privateKey) }, expectedStatus: 401 },
    { name: 'non-app token type', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ type: 'service' }), key.privateKey) }, expectedStatus: 401 },
    { name: 'unauthorized user email', headers: { 'cf-access-jwt-assertion': signAccessJwt(validClaims({ email: 'other@example.com' }), key.privateKey) }, expectedStatus: 403 },
    { name: 'missing email (service token style)', headers: { 'cf-access-jwt-assertion': signAccessJwt({ ...validClaims(), email: undefined }, key.privateKey) }, expectedStatus: 403 },
    { name: 'healthz with edge header denied', path: '/healthz', method: 'GET', headers: { 'cf-ray': '12345' }, expectedStatus: 404 },
  ];

  for (const tc of badCases) {
    const res = await fetch(`http://127.0.0.1:${port}${tc.path || '/mcp'}`, {
      method: tc.method || 'POST',
      headers: {
        accept: 'application/json, text/event-stream',
        'content-type': 'application/json',
        ...tc.headers,
      },
      body: tc.method === 'GET' ? undefined : JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'tools/call',
        params: { name: 'recall_search', arguments: { query: 'quillfern' } },
      }),
    });
    const text = await res.text();
    assert.equal(res.status, tc.expectedStatus, `${tc.name}: got ${res.status} (${text})`);
    for (const canary of canaries) {
      assert.ok(!text.includes(canary), `${tc.name} leaked canary ${canary}`);
    }
  }

  // RP-03: After revocation, the EXACT SAME client session gets no record content on its next call.
  revokeInState(path.join(stateDir, 'revocation.json'), { email: 'owner@example.com' });
  await assert.rejects(
    () => client.callTool({ name: 'recall_search', arguments: { query: 'quillfern' } }),
    /401|revoked|Unauthorized/i,
  );
  const rawAfterRevoke = await rawMcpPost(port, {
    headers: { 'cf-access-jwt-assertion': jwt },
    body: { jsonrpc: '2.0', id: 2, method: 'tools/call', params: { name: 'recall_search', arguments: { query: 'quillfern' } } },
  });
  assert.equal(rawAfterRevoke.status, 401);
  for (const canary of canaries) assert.ok(!rawAfterRevoke.text.includes(canary));
});

test('revocation via vault registrations.json and fail-closed on missing/corrupt revocation file', { skip: !supported }, async t => {
  const { vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key = makeRsaJwks('kid-v2');
  const jwt = signAccessJwt(validClaims(), key.privateKey, { kid: 'kid-v2' });

  const gateway = createGatewayServer({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'test-aud-123',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    staticJwks: key.jwks,
  });
  const { port } = await gateway.start();
  t.after(() => gateway.stop());

  const initBody = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
  };
  const okRes = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: initBody });
  assert.equal(okRes.status, 200);

  // Corrupt revocation.json -> must fail closed (401).
  fs.writeFileSync(path.join(stateDir, 'revocation.json'), '{not-json', { mode: 0o600 });
  const corruptRes = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: initBody });
  assert.equal(corruptRes.status, 401);

  // Restore valid revocation.json, then revoke in vault crew/registrations.json.
  atomicWriteJson(path.join(stateDir, 'revocation.json'), {
    schema: 1,
    revoked_all: false,
    revoked_before: null,
    revoked_emails: [],
    revoked_subs: [],
    updated_at: new Date().toISOString(),
  });
  const restoredRes = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: initBody });
  assert.equal(restoredRes.status, 200);

  revokeVaultCaller(vaultRoot, 'remote-chatgpt');
  const vaultRevokedRes = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: initBody });
  assert.equal(vaultRevokedRes.status, 401);
});

test('startup guardrails: refuses non-loopback host, writer callers, vaults without synthetic marker, or vaults inside HOME', { skip: !supported }, async t => {
  const { top, vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key = makeRsaJwks();

  const base = {
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'test-aud-123',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    staticJwks: key.jwks,
  };

  // Non-loopback host refused.
  assert.throws(() => createGatewayServer({ ...base, host: '0.0.0.0' }), /loopback/i);

  // Vault inside HOME refused.
  assert.throws(() => createGatewayServer({ ...base, vaultRoot: path.join(os.homedir(), 'not-a-probe-vault') }), /outside HOME/i);

  // State dir inside HOME refused by both server and sandbox.
  assert.throws(() => createGatewayServer({ ...base, stateDir: path.join(os.homedir(), 'not-a-probe-state') }), /outside HOME/i);
  assert.throws(() => buildSandboxArgs({ vaultRoot, stateDir: path.join(os.homedir(), 'not-a-probe-state') }), /outside HOME/i);

  // Userinfo trick in origin URL refused.
  assert.throws(() => validateLoopbackOriginUrl('http://127.0.0.1:80@evil.example/'), /127\.0\.0\.1/i);
  assert.equal(validateLoopbackOriginUrl('http://127.0.0.1:41234'), 'http://127.0.0.1:41234');

  // Vault without synthetic marker refused.
  const unmarked = path.join(top, 'unmarked');
  initialize(unmarked, { saveConfig: false });
  assert.throws(() => createGatewayServer({ ...base, vaultRoot: unmarked }), /synthetic probe marker/i);

  // Caller with writer authority refused.
  const policyPath = path.join(vaultRoot, 'crew/registrations.json');
  const policy = JSON.parse(fs.readFileSync(policyPath, 'utf8'));
  const writerPolicy = {
    ...policy,
    callers: policy.callers.map(c => c.name === 'remote-chatgpt'
      ? { ...c, writer: { state: 'active', author: { id: 'maple', role: 'assistant' }, authority: 'assistant_report' } }
      : c),
  };
  atomicWriteJson(policyPath, writerPolicy);
  assert.throws(() => createGatewayServer(base), /write authority/i);
});

test('Gate 3: bwrap sandbox confines gateway to throwaway synthetic vault and reflects host revocation immediately', { skip: !hasBwrap }, async t => {
  const { vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });

  // Probe from INSIDE the exact sandbox args that host files and writes are unreachable.
  const probeScript = `
    const assert = require('node:assert/strict');
    const fs = require('node:fs');
    const { createVault } = require('/app/lib/vault/store');
    const { readRevocationState } = require('/app/lib/gateway/revocation');

    // Secrets & host home must not exist in sandbox or in /proc/*/environ (including bwrap PID 1).
    assert.equal(process.env.CLOUDFLARE_API_TOKEN, undefined);
    assert.equal(process.env.HOME, '/nonexistent');
    for (const pid of fs.readdirSync('/proc').filter(name => /^\\d+$/.test(name))) {
      try {
        const rawEnv = fs.readFileSync('/proc/' + pid + '/environ', 'utf8');
        assert.ok(!rawEnv.includes('synthetic-must-not-leak'), 'Secret leaked in /proc/' + pid + '/environ');
        assert.ok(!rawEnv.includes('CLOUDFLARE_API_TOKEN'), 'Token key leaked in /proc/' + pid + '/environ');
      } catch (e) {
        if (!['EACCES', 'ENOENT', 'ESRCH'].includes(e.code)) throw e;
      }
    }
    for (const forbidden of ['/home', '/home/example/.env', '/nonexistent', '/app/.git']) {
      assert.throws(() => fs.statSync(forbidden), { code: 'ENOENT' }, 'Must not see ' + forbidden);
    }

    // Vault canonical files and revocation state must be kernel-enforced read-only (EROFS).
    for (const roTarget of [
      '/vault/vault.json',
      '/vault/top-level-forged.md',
      '/vault/atlas/forged.md',
      '/vault/sources/forged.md',
      '/vault/crew/registrations.json',
      '/state/revocation.json',
    ]) {
      assert.throws(() => fs.writeFileSync(roTarget, 'forged'), { code: 'EROFS' }, 'Must be EROFS: ' + roTarget);
    }

    // Legitimate synthetic reads and revocation state read succeed inside sandbox,
    // and system TLS certs remain readable for JWKS verification.
    assert.ok(fs.readFileSync('/etc/ssl/certs/ca-certificates.crt').length > 0);
    const v = createVault('/vault', 'remote-chatgpt', { indexDir: '/state/index' });
    const found = v.search({ query: 'quillfern', scope: 'sources' });
    assert.equal(found.state, 'matched');
    assert.equal(readRevocationState('/state/revocation.json').revoked_all, false);
    console.log('SANDBOX_PROVEN');
  `;

  const args = buildSandboxArgs({
    vaultRoot,
    stateDir,
    serveArgs: ['-e', probeScript],
    unshareNet: true,
  });
  const check = spawnSync('bwrap', args, {
    encoding: 'utf8',
    env: { ...CLEAN_SANDBOX_ENV },
  });
  assert.equal(check.status, 0, check.stderr);
  assert.match(check.stdout, /SANDBOX_PROVEN/);

  // Launch the real gateway binary inside bwrap with a canary secret in caller env
  // and verify live HTTP healthz, unauthenticated 401, and scrubbed /proc/*/environ.
  const child = spawnSandboxedGateway({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'test-aud-sandbox',
    allowEntries: ['owner@example.com=remote-chatgpt'],
  }, {
    env: { ...process.env, CLOUDFLARE_API_TOKEN: 'synthetic-must-not-leak' },
  });
  t.after(() => child.kill('SIGTERM'));

  const listening = await new Promise((resolve, reject) => {
    let out = '';
    let err = '';
    const timer = setTimeout(() => reject(new Error(`Sandbox gateway startup timeout: ${err}`)), 8000);
    child.stdout.on('data', chunk => {
      out += chunk.toString('utf8');
      const nl = out.indexOf('\n');
      if (nl >= 0) {
        clearTimeout(timer);
        resolve(JSON.parse(out.slice(0, nl)));
      }
    });
    child.stderr.on('data', chunk => { err += chunk.toString('utf8'); });
    child.once('exit', code => {
      clearTimeout(timer);
      reject(new Error(`Sandbox gateway exited early (${code}): ${err}`));
    });
  });

  // Verify the live bwrap launcher process itself (and descendants) received NO canary secret.
  const liveProcEnv = fs.readFileSync(`/proc/${child.pid}/environ`, 'utf8');
  assert.ok(!liveProcEnv.includes('synthetic-must-not-leak'));
  assert.ok(!liveProcEnv.includes('CLOUDFLARE_API_TOKEN'));

  const health = await fetch(`http://127.0.0.1:${listening.port}/healthz`);
  assert.equal(health.status, 200);
  const unauth = await rawMcpPost(listening.port, { body: { jsonrpc: '2.0', id: 1, method: 'tools/list' } });
  assert.equal(unauth.status, 401);

  // Atomically revoke from host outside sandbox and confirm sandbox sees the new file immediately.
  revokeInState(path.join(stateDir, 'revocation.json'), { all: true });
  const verifyVisible = spawnSync('bwrap', buildSandboxArgs({
    vaultRoot,
    stateDir,
    serveArgs: ['-e', 'const r = require("/app/lib/gateway/revocation").readRevocationState("/state/revocation.json"); if (!r.revoked_all) process.exit(2);'],
    unshareNet: true,
  }), { encoding: 'utf8' });
  assert.equal(verifyVisible.status, 0, verifyVisible.stderr);
});

test('Cloudflare deploy order, Gate 4 collision refusal, revocation, and idempotent teardown', { skip: !supported }, async t => {
  const { top } = makeTempWorkspace(t);
  const calls = [];
  const state = {
    apps: new Map(),
    policies: new Map(),
    tunnels: new Map(),
    dns: new Map(),
    revokedApps: [],
  };

  const mockApi = http.createServer((req, res) => {
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      const body = raw ? JSON.parse(raw) : undefined;
      const u = new URL(req.url, 'http://127.0.0.1');
      const p = u.pathname;
      calls.push(`${req.method} ${p}`);

      const ok = result => {
        res.writeHead(200, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ success: true, result }));
      };
      const notFound = () => {
        res.writeHead(404, { 'content-type': 'application/json' });
        res.end(JSON.stringify({ success: false, errors: [{ code: 404, message: 'Not found' }] }));
      };

      if (req.method === 'GET' && p === '/zones') {
        return ok([{ id: 'zone-1', name: 'example.com', account: { id: 'acc-1' } }]);
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/access/organizations') {
        return ok({ auth_domain: 'example.cloudflareaccess.com' });
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/access/identity_providers') {
        return ok([{ id: 'idp-otp', type: 'onetimepin' }]);
      }
      if (req.method === 'GET' && p === '/zones/zone-1/dns_records') {
        const name = u.searchParams.get('name');
        return ok([...state.dns.values()].filter(r => !name || r.name === name));
      }
      if (req.method === 'POST' && p === '/zones/zone-1/dns_records') {
        const rec = { id: 'dns-1', ...body };
        state.dns.set(rec.id, rec);
        return ok(rec);
      }
      if (req.method === 'DELETE' && p.startsWith('/zones/zone-1/dns_records/')) {
        const id = p.split('/').pop();
        if (!state.dns.delete(id)) return notFound();
        return ok({ id });
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/access/apps') {
        return ok([...state.apps.values()]);
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/access/apps/app-1') {
        const app = state.apps.get('app-1');
        return app ? ok(app) : notFound();
      }
      if (req.method === 'POST' && p === '/accounts/acc-1/access/apps') {
        const app = { id: 'app-1', aud: 'aud-probe-1', ...body };
        state.apps.set(app.id, app);
        return ok(app);
      }
      if (req.method === 'PUT' && p === '/accounts/acc-1/access/apps/app-1') {
        const updated = { ...state.apps.get('app-1'), ...body };
        state.apps.set('app-1', updated);
        return ok(updated);
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/access/apps/app-1/policies') {
        return ok([...state.policies.values()]);
      }
      if (req.method === 'POST' && p === '/accounts/acc-1/access/apps/app-1/policies') {
        const pol = { id: 'pol-1', ...body };
        state.policies.set(pol.id, pol);
        return ok(pol);
      }
      if (req.method === 'POST' && p === '/accounts/acc-1/access/apps/app-1/revoke_tokens') {
        state.revokedApps.push('app-1');
        return ok({});
      }
      if (req.method === 'DELETE' && p.startsWith('/accounts/acc-1/access/apps/')) {
        const id = p.split('/').pop();
        if (!state.apps.delete(id)) return notFound();
        return ok({ id });
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/cfd_tunnel') {
        const name = u.searchParams.get('name');
        return ok([...state.tunnels.values()].filter(tun => !name || tun.name === name));
      }
      if (req.method === 'POST' && p === '/accounts/acc-1/cfd_tunnel') {
        const tun = { id: 'tun-1', name: body.name };
        state.tunnels.set(tun.id, tun);
        return ok(tun);
      }
      if (req.method === 'PUT' && p === '/accounts/acc-1/cfd_tunnel/tun-1/configurations') {
        return ok({ config: body.config });
      }
      if (req.method === 'GET' && p === '/accounts/acc-1/cfd_tunnel/tun-1/token') {
        return ok('mock-tunnel-token-value');
      }
      if (req.method === 'DELETE' && p === '/accounts/acc-1/cfd_tunnel/tun-1/connections') {
        return ok({});
      }
      if (req.method === 'DELETE' && p.startsWith('/accounts/acc-1/cfd_tunnel/')) {
        const id = p.split('/').pop();
        if (!state.tunnels.delete(id)) return notFound();
        return ok({ id });
      }
      return notFound();
    });
  });

  await new Promise(resolve => mockApi.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => mockApi.close(resolve)));
  const apiBase = `http://127.0.0.1:${mockApi.address().port}`;
  const client = createCloudflareClient({ token: 'synthetic-scoped-token', apiBase });

  const receiptPath = path.join(top, 'receipt.json');
  const tokenPath = path.join(top, 'tunnel-token');

  const { receipt } = await deployProbeResources({
    client,
    zoneName: 'example.com',
    hostname: 'memory-probe.example.com',
    tunnelName: '00system-memory-probe',
    originUrl: 'http://127.0.0.1:49999',
    allowedEmail: 'owner@example.com',
    receiptPath,
    tunnelTokenPath: tokenPath,
  });

  // Gate 5: Access app and policy created BEFORE DNS exists.
  assert.equal(receipt.access_app_id, 'app-1');
  assert.equal(receipt.access_policy_id, 'pol-1');
  assert.equal(receipt.tunnel_id, 'tun-1');
  assert.equal(receipt.dns_record_id, null);

  const finalReceipt = await createProbeDns({ client, receipt, receiptPath });
  assert.equal(finalReceipt.dns_record_id, 'dns-1');
  const appIdx = calls.indexOf('POST /accounts/acc-1/access/apps');
  const polIdx = calls.indexOf('POST /accounts/acc-1/access/apps/app-1/policies');
  const dnsIdx = calls.indexOf('POST /zones/zone-1/dns_records');
  assert.ok(appIdx < polIdx && polIdx < dnsIdx, 'Access app and policy must precede DNS creation');

  // Gate 4: Second deploy against same hostname refuses to edit existing resources.
  await assert.rejects(
    () => deployProbeResources({
      client,
      zoneName: 'example.com',
      hostname: 'memory-probe.example.com',
      tunnelName: '00system-memory-probe-2',
      originUrl: 'http://127.0.0.1:49999',
      allowedEmail: 'owner@example.com',
    }),
    /existing DNS record/i,
  );

  // Revoke edge tokens.
  const rev = await revokeEdgeTokens({ client, receipt: finalReceipt });
  assert.equal(rev.revoked, true);
  assert.deepEqual(state.revokedApps, ['app-1']);

  // Verify DCR enabled was explicitly set on Managed OAuth PUT.
  assert.equal(state.apps.get('app-1').oauth_configuration.dynamic_client_registration.enabled, true);

  assert.deepEqual(state.apps.get('app-1').oauth_configuration.dynamic_client_registration.allowed_uris, [
    'https://chatgpt.com/connector_platform_oauth_redirect',
    'https://chatgpt.com/connector/oauth/*',
    'https://claude.ai/api/mcp/auth_callback',
    'https://claude.com/api/mcp/auth_callback',
  ]);
  assert.ok(Date.parse(receipt.expires_at) > Date.now());

  // Teardown deletes DNS first, then Access app, then Tunnel, and is idempotent.
  const td1 = await teardownProbeResources({ client, receipt: finalReceipt, receiptPath });
  assert.deepEqual(td1, { dns: 'deleted', revoke_tokens: 'revoked', access_app: 'deleted', tunnel: 'deleted', warnings: [], errors: [] });
  const td2 = await teardownProbeResources({ client, receipt: finalReceipt });
  assert.deepEqual(td2, { dns: 'already_absent', revoke_tokens: 'revoked', access_app: 'already_absent', tunnel: 'already_absent', warnings: [], errors: [] });

  // Stale torn-down receipt cannot recreate DNS.
  const tornDownReceipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
  assert.equal(tornDownReceipt.torn_down, true);
  await assert.rejects(() => createProbeDns({ client, receipt: tornDownReceipt }), /torn-down/i);
  fs.rmSync(tokenPath, { force: true });
  const customUris = ['https://connector.example.com/oauth/callback'];
  const envFile = path.join(top, 'mock-token.env');
  fs.writeFileSync(envFile, 'CLOUDFLARE_API_TOKEN=fixture-scoped-token\n');
  const deployScript = `
    const cloudflare = require(${JSON.stringify(path.join(repo, 'lib/gateway/cloudflare'))});
    const createCloudflareClient = cloudflare.createCloudflareClient;
    cloudflare.createCloudflareClient = options => createCloudflareClient({
      ...options, apiBase: ${JSON.stringify(apiBase)},
    });
    process.argv.splice(1, 0, ${JSON.stringify(path.join(repo, 'index.js'))});
    require(process.argv[1]);
  `;
  const deploy = startChild(t, process.execPath, [
    '-e', deployScript, '--', 'gateway', 'deploy-cf', '--live', '--zone', 'example.com',
    '--hostname', 'memory.example.com', '--tunnel', '00system-memory-live',
    '--origin', 'http://127.0.0.1:49999', '--email', 'owner@example.com',
    '--receipt', receiptPath, '--token-file', tokenPath, '--state', path.join(top, 'state'),
    '--token-env', envFile, '--redirect-uri', customUris[0],
  ]);
  let deployErrors = '';
  deploy.stderr.setEncoding('utf8').on('data', part => { deployErrors += part; });
  deploy.stdout.resume();
  assert.deepEqual(await once(deploy, 'exit'), [0, null], deployErrors);
  const permanentReceipt = JSON.parse(fs.readFileSync(receiptPath, 'utf8'));
  assert.equal(permanentReceipt.expires_at, null);
  assert.deepEqual(state.apps.get('app-1').oauth_configuration.dynamic_client_registration.allowed_uris, customUris);
  await teardownProbeResources({ client, receipt: permanentReceipt, receiptPath });

});

test('B1, B3, B4 & in-flight revocation: malformed URLs never crash, revoke-cf revokes locally first, partial rollback persists receipt & continues', { skip: !supported }, async t => {
  const { top, vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key = makeRsaJwks('kid-b1');
  const jwt = signAccessJwt(validClaims({ aud: ['aud-b1'] }), key.privateKey, { kid: 'kid-b1' });

  const gateway = createGatewayServer({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'aud-b1',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    staticJwks: key.jwks,
  });
  const { port } = await gateway.start();
  t.after(() => gateway.stop());

  // B1: Malformed request targets return 400 and never crash the gateway.
  for (const badTarget of ['//', '//[', 'http://[']) {
    const rawResp = await new Promise((resolve, reject) => {
      const sock = net.createConnection({ host: '127.0.0.1', port }, () => {
        sock.write(`GET ${badTarget} HTTP/1.1\r\nHost: 127.0.0.1:${port}\r\nConnection: close\r\n\r\n`);
      });
      let data = '';
      sock.on('data', chunk => { data += chunk.toString('utf8'); });
      sock.on('end', () => resolve(data));
      sock.on('error', reject);
    });
    assert.match(rawResp, /^HTTP\/1\.1 400 /);
  }
  assert.equal((await fetch(`http://127.0.0.1:${port}/healthz`)).status, 200);

  // In-flight body revocation: open POST /mcp, send headers, revoke BEFORE body finishes -> zero record content.
  const inFlightResp = await new Promise((resolve, reject) => {
    const bodyText = JSON.stringify({
      jsonrpc: '2.0',
      id: 7,
      method: 'tools/call',
      params: { name: 'recall_search', arguments: { query: 'quillfern' } },
    });
    const req = http.request({
      host: '127.0.0.1',
      port,
      path: '/mcp',
      method: 'POST',
      headers: {
        accept: 'application/json, text/event-stream',
        'content-type': 'application/json',
        'content-length': Buffer.byteLength(bodyText),
        'cf-access-jwt-assertion': jwt,
      },
    }, res => {
      let data = '';
      res.on('data', c => { data += c; });
      res.on('end', () => resolve({ status: res.statusCode, text: data }));
    });
    req.on('error', reject);
    req.write(bodyText.slice(0, 20));
    setTimeout(() => {
      revokeInState(path.join(stateDir, 'revocation.json'), { all: true });
      req.end(bodyText.slice(20));
    }, 30);
  });
  assert.ok(!inFlightResp.text.includes('quillfern'), `Leaked record after in-flight revoke: ${inFlightResp.text}`);

  // B3: revoke-cf revokes local state and vault caller FIRST even when Cloudflare token is missing.
  atomicWriteJson(path.join(stateDir, 'revocation.json'), {
    schema: 1,
    revoked_all: false,
    revoked_before: null,
    revoked_emails: [],
    revoked_subs: [],
    updated_at: new Date().toISOString(),
  });
  const receiptFile = path.join(top, 'dummy-receipt.json');
  atomicWriteJson(receiptFile, { account_id: 'acc-1', access_app_id: 'app-1' });
  const revRun = spawnSync(process.execPath, [
    path.join(repo, 'index.js'), 'gateway', 'revoke-cf',
    '--receipt', receiptFile,
    '--state', stateDir,
    '--root', vaultRoot,
    '--caller', 'remote-chatgpt',
    '--token-env', path.join(top, 'missing.env'),
  ], { encoding: 'utf8' });
  assert.equal(revRun.status, 1, 'Expected nonzero exit on edge failure');
  const revOut = JSON.parse(revRun.stdout);
  assert.equal(revOut.local.revoked_all, true);
  assert.equal(revOut.vault.revoked, true);
  assert.ok(revOut.edge_error);
  const revDisk = JSON.parse(fs.readFileSync(path.join(stateDir, 'revocation.json'), 'utf8'));
  assert.equal(revDisk.revoked_all, true);
  const regDisk = JSON.parse(fs.readFileSync(path.join(vaultRoot, 'crew/registrations.json'), 'utf8'));
  assert.equal(regDisk.callers.find(c => c.name === 'remote-chatgpt').revoked, true);

  // B4: Partial rollback failure still attempts tunnel delete, writes receipt, and reports surviving IDs.
  let tunnelDeleted = false;
  const failApi = http.createServer((req, res) => {
    let raw = '';
    req.on('data', c => { raw += c; });
    req.on('end', () => {
      const p = new URL(req.url, 'http://127.0.0.1').pathname;
      const send = (status, payload) => {
        res.writeHead(status, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };
      if (req.method === 'GET' && p === '/zones') return send(200, { success: true, result: [{ id: 'z1', name: 'example.com', account: { id: 'a1' } }] });
      if (req.method === 'GET' && p === '/accounts/a1/access/organizations') return send(200, { success: true, result: { auth_domain: 'example.cloudflareaccess.com' } });
      if (req.method === 'GET' && p === '/accounts/a1/access/identity_providers') return send(200, { success: true, result: [{ id: 'idp-1', type: 'onetimepin' }] });
      if (req.method === 'GET' && p === '/zones/z1/dns_records') return send(200, { success: true, result: [] });
      if (req.method === 'GET' && p === '/accounts/a1/access/apps') return send(200, { success: true, result: [] });
      if (req.method === 'GET' && p === '/accounts/a1/cfd_tunnel') return send(200, { success: true, result: [] });
      if (req.method === 'POST' && p === '/accounts/a1/access/apps') return send(200, { success: true, result: { id: 'app-fail', aud: 'aud-fail' } });
      if (req.method === 'POST' && p === '/accounts/a1/access/apps/app-fail/policies') return send(200, { success: true, result: { id: 'pol-fail' } });
      if (req.method === 'GET' && p === '/accounts/a1/access/apps/app-fail') return send(200, { success: true, result: { id: 'app-fail', aud: 'aud-fail' } });
      if (req.method === 'PUT' && p === '/accounts/a1/access/apps/app-fail') return send(200, { success: true, result: { id: 'app-fail', aud: 'aud-fail', oauth_configuration: { enabled: true } } });
      if (req.method === 'GET' && p === '/accounts/a1/access/apps/app-fail/policies') {
        return send(200, { success: true, result: [{ id: 'pol-fail', decision: 'allow', include: [{ email: { email: 'owner@example.com' } }] }] });
      }
      if (req.method === 'POST' && p === '/accounts/a1/cfd_tunnel') return send(200, { success: true, result: { id: 'tun-fail' } });
      if (req.method === 'PUT' && p === '/accounts/a1/cfd_tunnel/tun-fail/configurations') return send(500, { success: false, errors: [{ code: 500, message: 'config failed' }] });
      if (req.method === 'DELETE' && p === '/accounts/a1/access/apps/app-fail') return send(500, { success: false, errors: [{ code: 500, message: 'delete app failed' }] });
      if (req.method === 'DELETE' && p === '/accounts/a1/cfd_tunnel/tun-fail/connections') return send(200, { success: true, result: {} });
      if (req.method === 'DELETE' && p === '/accounts/a1/cfd_tunnel/tun-fail') {
        tunnelDeleted = true;
        return send(200, { success: true, result: { id: 'tun-fail' } });
      }
      return send(200, { success: true, result: {} });
    });
  });
  await new Promise(resolve => failApi.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => failApi.close(resolve)));
  const failClient = createCloudflareClient({ token: 'tok', apiBase: `http://127.0.0.1:${failApi.address().port}` });
  const failReceipt = path.join(top, 'fail-receipt.json');
  await assert.rejects(
    () => deployProbeResources({
      client: failClient,
      zoneName: 'example.com',
      hostname: 'memory-probe.example.com',
      tunnelName: '00system-memory-probe',
      originUrl: 'http://127.0.0.1:49999',
      allowedEmail: 'owner@example.com',
      receiptPath: failReceipt,
    }),
    /Rollback incomplete.*app-fail/,
  );
  assert.equal(tunnelDeleted, true, 'Tunnel deletion must still run when Access app deletion fails');
  const saved = JSON.parse(fs.readFileSync(failReceipt, 'utf8'));
  assert.equal(saved.access_app_id, 'app-fail');
  assert.equal(saved.tunnel_id, null);

  // Unwritable receipt path must fail BEFORE any POST request is issued.
  const postCalls = [];
  const countApi = http.createServer((req, res) => {
    const p = new URL(req.url, 'http://127.0.0.1').pathname;
    if (req.method === 'POST') postCalls.push(p);
    const ok = result => {
      res.writeHead(200, { 'content-type': 'application/json' });
      res.end(JSON.stringify({ success: true, result }));
    };
    if (p === '/zones') return ok([{ id: 'z1', name: 'example.com', account: { id: 'a1' } }]);
    if (p === '/accounts/a1/access/organizations') return ok({ auth_domain: 'example.cloudflareaccess.com' });
    if (p === '/accounts/a1/access/identity_providers') return ok([{ id: 'idp-1', type: 'onetimepin' }]);
    return ok([]);
  });
  await new Promise(resolve => countApi.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => countApi.close(resolve)));
  const countClient = createCloudflareClient({ token: 'tok', apiBase: `http://127.0.0.1:${countApi.address().port}` });
  await assert.rejects(
    () => deployProbeResources({
      client: countClient,
      zoneName: 'example.com',
      hostname: 'memory-probe.example.com',
      tunnelName: '00system-memory-probe',
      originUrl: 'http://127.0.0.1:49999',
      allowedEmail: 'owner@example.com',
      receiptPath: path.join(top, 'does-not-exist', 'receipt.json'),
    }),
    /ENOENT/,
  );
  assert.deepEqual(postCalls, [], 'Unwritable receipt path must not issue any POST');

  // Teardown must retain Access app if DNS delete fails, and retain tunnel_id if DNS lookup fails.
  let appDeleteAttempted = false;
  let revokeAttempted = false;
  const dnsFailApi = http.createServer((req, res) => {
    const p = new URL(req.url, 'http://127.0.0.1').pathname;
    const send = (status, payload) => {
      res.writeHead(status, { 'content-type': 'application/json' });
      res.end(JSON.stringify(payload));
    };
    if (req.method === 'DELETE' && p === '/zones/z1/dns_records/dns-1') {
      return send(500, { success: false, errors: [{ code: 500, message: 'dns delete failed' }] });
    }
    if (req.method === 'POST' && p === '/accounts/a1/access/apps/app-keep/revoke_tokens') {
      revokeAttempted = true;
      return send(200, { success: true, result: {} });
    }
    if (req.method === 'DELETE' && p === '/accounts/a1/access/apps/app-keep') {
      appDeleteAttempted = true;
      return send(200, { success: true, result: {} });
    }
    return send(200, { success: true, result: {} });
  });
  await new Promise(resolve => dnsFailApi.listen(0, '127.0.0.1', resolve));
  t.after(() => new Promise(resolve => dnsFailApi.close(resolve)));
  const dnsFailClient = createCloudflareClient({ token: 'tok', apiBase: `http://127.0.0.1:${dnsFailApi.address().port}` });
  const keepReceiptPath = path.join(top, 'keep-receipt.json');
  const keepReceipt = {
    account_id: 'a1',
    zone_id: 'z1',
    hostname: 'memory-probe.example.com',
    dns_record_id: 'dns-1',
    access_app_id: 'app-keep',
    tunnel_id: 'tun-keep',
  };
  await assert.rejects(
    () => teardownProbeResources({ client: dnsFailClient, receipt: keepReceipt, receiptPath: keepReceiptPath }),
    /Retained Access app while DNS may still be live/,
  );
  assert.equal(revokeAttempted, true, 'Access tokens must still be revoked');
  assert.equal(appDeleteAttempted, false, 'Access app must not be deleted while DNS survives');
  const afterKeep = JSON.parse(fs.readFileSync(keepReceiptPath, 'utf8'));
  assert.equal(afterKeep.access_app_id, 'app-keep');
  assert.equal(afterKeep.torn_down, undefined);

  // Wrong --caller in revoke-cf still revokes local state and prints JSON with vault_error + edge_error.
  atomicWriteJson(path.join(stateDir, 'revocation.json'), {
    schema: 1,
    revoked_all: false,
    revoked_before: null,
    revoked_emails: [],
    revoked_subs: [],
    updated_at: new Date().toISOString(),
  });
  const badCallerRev = spawnSync(process.execPath, [
    path.join(repo, 'index.js'), 'gateway', 'revoke-cf',
    '--receipt', receiptFile,
    '--state', stateDir,
    '--root', vaultRoot,
    '--caller', 'no-such-caller',
    '--token-env', path.join(top, 'missing.env'),
  ], { encoding: 'utf8' });
  assert.equal(badCallerRev.status, 1);
  const badCallerOut = JSON.parse(badCallerRev.stdout);
  assert.equal(badCallerOut.local.revoked_all, true);
  assert.match(badCallerOut.vault_error, /not found/i);
  assert.ok(badCallerOut.edge_error);
});

test('expiresAt enforces 72h TTL fail-closed before and during requests', { skip: !supported }, async t => {
  const { vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key = makeRsaJwks('kid-ttl');
  let nowMs = Date.now();
  const expiresAt = new Date(nowMs + 60_000).toISOString();

  const gateway = createGatewayServer({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'aud-ttl',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    expiresAt,
    now: () => nowMs,
    staticJwks: key.jwks,
  });
  const { port } = await gateway.start();
  t.after(() => gateway.stop());

  const jwt = signAccessJwt(validClaims({
    aud: ['aud-ttl'],
    iat: Math.floor(nowMs / 1000) - 5,
    nbf: Math.floor(nowMs / 1000) - 5,
    exp: Math.floor(nowMs / 1000) + 600,
  }), key.privateKey, { kid: 'kid-ttl' });

  const searchBody = {
    jsonrpc: '2.0',
    id: 1,
    method: 'tools/call',
    params: { name: 'recall_search', arguments: { query: 'quillfern' } },
  };
  const okBefore = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: searchBody });
  assert.equal(okBefore.status, 200);
  assert.ok(okBefore.text.includes('quillfern'));

  // Advance clock past expiresAt -> immediately denied with 401 and zero record content.
  nowMs += 120_000;
  const deniedAfter = await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt }, body: searchBody });
  assert.equal(deniedAfter.status, 401);
  assert.ok(!deniedAfter.text.includes('quillfern'));
});

test('JWKS key rotation refresh and revoked_before timestamp enforcement', { skip: !supported }, async t => {
  const { vaultRoot, stateDir } = makeTempWorkspace(t);
  await seedProbeVault({ vaultRoot, stateDir, callerName: 'remote-chatgpt' });
  const key1 = makeRsaJwks('kid-1');
  const key2 = makeRsaJwks('kid-2');
  let activeJwks = key1.jwks;
  let fetchCount = 0;

  const gateway = createGatewayServer({
    vaultRoot,
    stateDir,
    host: '127.0.0.1',
    port: 0,
    publicHost: 'memory-probe.example.com',
    allowLoopbackHost: true,
    accessTeamDomain: 'example.cloudflareaccess.com',
    accessAudience: 'test-aud-rot',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    now: () => Date.now(),
    jwksFetcher: async () => {
      fetchCount++;
      return activeJwks;
    },
  });
  const { port } = await gateway.start();
  t.after(() => gateway.stop());

  const initBody = {
    jsonrpc: '2.0',
    id: 1,
    method: 'initialize',
    params: { protocolVersion: '2025-03-26', capabilities: {}, clientInfo: { name: 't', version: '1' } },
  };
  const claims1 = validClaims({ aud: ['test-aud-rot'] });
  const jwt1 = signAccessJwt(claims1, key1.privateKey, { kid: 'kid-1' });
  assert.equal((await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt1 }, body: initBody })).status, 200);
  assert.equal(fetchCount, 1);

  // Rotate to key2; wait/bypass cooldown by using a second verifier instance with controllable clock for deterministic cooldown check,
  // and verify revoked_before immediately blocks earlier iat tokens while allowing newer iat tokens.
  revokeInState(path.join(stateDir, 'revocation.json'), { before: claims1.iat });
  assert.equal((await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwt1 }, body: initBody })).status, 401);

  const claimsNewer = validClaims({ aud: ['test-aud-rot'], iat: claims1.iat + 1 });
  const jwtNewer = signAccessJwt(claimsNewer, key1.privateKey, { kid: 'kid-1' });
  assert.equal((await rawMcpPost(port, { headers: { 'cf-access-jwt-assertion': jwtNewer }, body: initBody })).status, 200);

  // Verify key rotation via jwksFetcher with mock clock past cooldown.
  let fakeNow = Date.now();
  const { createAccessJwtVerifier } = require('../lib/gateway/jwt');
  activeJwks = key1.jwks;
  const verifier = createAccessJwtVerifier({
    teamDomain: 'example.cloudflareaccess.com',
    audience: 'test-aud-rot',
    allowedUsers: { 'owner@example.com': 'remote-chatgpt' },
    now: () => fakeNow,
    jwksFetcher: async () => activeJwks,
  });
  await verifier.verify(jwt1);
  activeJwks = key2.jwks;
  fakeNow += 15_000;
  const jwt2 = signAccessJwt(validClaims({ aud: ['test-aud-rot'] }), key2.privateKey, { kid: 'kid-2' });
  const verified2 = await verifier.verify(jwt2);
  assert.equal(verified2.caller, 'remote-chatgpt');
});

function gatewayCommand(...args) {
  return spawnSync(process.execPath, [path.join(repo, 'index.js'), 'gateway', ...args], { encoding: 'utf8' });
}

function startChild(t, executable, args, options) {
  const child = spawn(executable, args, options);
  t.after(() => child.kill('SIGKILL'));
  return child;
}

async function firstOutputLine(child) {
  const { createInterface } = require('node:readline');
  const lines = createInterface({ input: child.stdout });
  let stderr = '';
  child.stderr.setEncoding('utf8').on('data', part => { stderr += part; });
  try {
    for await (const line of lines) return line;
    assert.fail(`Child did not report readiness: ${stderr}`);
  } finally {
    lines.close();
  }
}

test('register creates an atomic, read-only caller, including identity pins on strict vaults', t => {
  const { vaultRoot } = makeTempWorkspace(t);
  initialize(vaultRoot, { mode: 'strict', saveConfig: false });
  const { pinIdentities } = require('../lib/vault/store');
  pinIdentities(vaultRoot);

  const args = ['register', '--root', vaultRoot, '--caller', 'remote-reader'];
  const created = gatewayCommand(...args);
  assert.equal(created.status, 0, created.stderr);
  assert.equal(JSON.parse(created.stdout).registered_new, true);
  const registrationsFile = path.join(vaultRoot, 'crew/registrations.json');
  const registered = fs.readFileSync(registrationsFile);
  const caller = JSON.parse(registered).callers.find(entry => entry.name === 'remote-reader');
  assert.deepEqual(caller.scopes, ['atlas', 'sources']);
  assert.equal(caller.revoked ?? false, false);
  assert.equal(Object.hasOwn(caller, 'writer'), false);
  assert.match(caller.soul, /^[0-9a-f]{64}$/);
  assert.equal(createVault(vaultRoot, caller.name).orient().synth, caller.name);
  const existing = gatewayCommand(...args);
  assert.equal(existing.status, 0, existing.stderr);
  assert.equal(JSON.parse(existing.stdout).registered_new, false);
  const writer = gatewayCommand('register', '--root', vaultRoot, '--caller', 'assistant');
  assert.equal(writer.status, 1);
  assert.match(writer.stderr, /different permissions/);
  assert.deepEqual(fs.readFileSync(registrationsFile), registered);
});

test('gateway accepts 0775 state ancestors under umask 0002 and rejects a writable index', t => {
  const { top, vaultRoot } = makeTempWorkspace(t);
  const localState = path.join(top, '.local/state');
  const stateDir = path.join(localState, 'gateway');
  initialize(vaultRoot, { saveConfig: false });

  const previousUmask = process.umask(0o002);
  try {
    fs.mkdirSync(stateDir, { recursive: true, mode: 0o777 });
    for (const dir of [path.dirname(localState), localState, stateDir]) {
      assert.equal(fs.statSync(dir).mode & 0o777, 0o775);
    }
    const { indexDir } = gatewayPaths(vaultRoot, stateDir, true);
    assert.equal(indexDir, path.join(stateDir, 'index'));
    assert.equal(fs.statSync(indexDir).mode & 0o777, 0o700);
    for (const mode of [0o770, 0o702]) {
      fs.chmodSync(indexDir, mode);
      assert.throws(() => gatewayPaths(vaultRoot, stateDir, true), /mode 0700|unsafe ancestor|world-writable/i);
    }
  } finally {
    process.umask(previousUmask);
  }
});

test('live CLI uses bwrap; authenticated searches reconcile with no vault writes during capture', {
  skip: !hasBwrap,
  timeout: 20_000,
}, async t => {
  const { top, stateDir } = makeTempWorkspace(t);
  // Use a directory under a stand-in HOME to exercise the live-mode exception.
  const testHome = path.join(top, 'home');
  const vaultRoot = path.join(testHome, 'vault');
  initialize(vaultRoot, { saveConfig: false });
  fs.writeFileSync(path.join(testHome, 'private-marker'), 'host-only');
  for (const args of [
    ['register', '--root', vaultRoot, '--caller', 'remote-reader'],
    ['init-state', '--state', stateDir],
  ]) {
    const result = gatewayCommand(...args);
    assert.equal(result.status, 0, result.stderr);
  }
  const local = createVault(vaultRoot, 'assistant');
  local.log({ key: 'fixture:initial', kind: 'note', title: 'Fixture', body: 'Quillfern cache fixture.' });
  local.search({ query: 'quillfern' });
  const liveIndex = path.join(vaultRoot, '.00system/recall.sqlite');
  assert.ok(fs.statSync(liveIndex).size > 0);
  const before = snapshotTree(vaultRoot);

  const cliArgs = [
    path.join(repo, 'index.js'), 'gateway', 'run-sandboxed', '--root', vaultRoot, '--state', stateDir,
    '--port', '0', '--allow-loopback-host', '--access-team', 'example.cloudflareaccess.com',
    '--access-aud', 'test-aud-123', '--allow', 'owner@example.com=remote-reader',
  ];
  const env = { ...process.env, HOME: testHome, CLOUDFLARE_API_TOKEN: 'fixture-host-canary' };
  const probeDefault = spawnSync(process.execPath, cliArgs, { env, encoding: 'utf8' });
  assert.equal(probeDefault.status, 1);
  assert.match(probeDefault.stderr, /outside HOME/);
  const unsandboxed = spawnSync(process.execPath, cliArgs.map(arg => arg === 'run-sandboxed' ? 'serve' : arg).concat('--live'), {
    env, encoding: 'utf8',
  });
  assert.equal(unsandboxed.status, 1);
  assert.match(unsandboxed.stderr, /run-sandboxed --live/);

  const cli = startChild(t, process.execPath, cliArgs.concat('--live'), { env });
  const { port: cliPort } = JSON.parse(await firstOutputLine(cli));
  const health = await fetch(`http://127.0.0.1:${cliPort}/healthz`).then(res => res.json());
  assert.equal(health.mode, 'read-only-live');
  const cliExit = once(cli, 'exit');
  cli.kill('SIGTERM');
  assert.deepEqual(await cliExit, [0, null]);

  // Use the real live sandbox mounts and local fixture JWKS for offline authentication.
  const key = makeRsaJwks();
  const serveArgs = ['-e', `
    const assert = require('node:assert/strict');
    const fs = require('node:fs');
    assert.equal(process.env.HOME, '/nonexistent');
    assert.equal(process.env.CLOUDFLARE_API_TOKEN, undefined);
    for (const target of ['/home', ${JSON.stringify(testHome)}, '/vault/.00system', '/vault/.gitignore']) {
      assert.throws(() => fs.statSync(target), { code: 'ENOENT' });
    }
    for (const target of ['/vault/vault.json', '/vault/atlas/forged', '/vault/sources/forged',
                           '/vault/crew/registrations.json', '/state/revocation.json']) {
      assert.throws(() => fs.writeFileSync(target, 'forged'), { code: 'EROFS' });
    }
    const { createGatewayServer } = require('/app/lib/gateway/server');
    createGatewayServer({
      live: true, vaultRoot: '/vault', stateDir: '/state', allowLoopbackHost: true,
      accessTeamDomain: 'example.cloudflareaccess.com', accessAudience: 'test-aud-123',
      allowedUsers: { 'owner@example.com': 'remote-reader' },
      staticJwks: ${JSON.stringify(key.jwks)},
    }).start().then(bound => console.log(JSON.stringify(bound))).catch(e => { throw e; });
  `];
  const child = startChild(t, '/usr/bin/bwrap',
    buildSandboxArgs({ vaultRoot, stateDir, live: true, serveArgs }), { env: CLEAN_SANDBOX_ENV });
  const { port } = JSON.parse(await firstOutputLine(child));
  const headers = { 'cf-access-jwt-assertion': signAccessJwt(validClaims(), key.privateKey) };
  const rpc = query => rawMcpPost(port, { headers, body: {
    jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name: 'recall_search', arguments: { query } },
  } });
  const search = async query => {
    const response = await rpc(query);
    assert.equal(response.status, 200, response.text);
    return JSON.parse(JSON.parse(response.text).result.content[0].text);
  };

  assert.equal((await search('quillfern')).state, 'matched');
  assert.equal((await search('maplewheel')).state, 'no_match');
  assert.deepEqual(snapshotTree(vaultRoot), before);
  assert.ok(fs.statSync(path.join(stateDir, 'index/recall.sqlite')).size > 0);

  // Pause a separate local capture after the canonical file is linked and
  // before publish removes the runtime staging file. Search while both exist.
  const capture = startChild(t, process.execPath, ['-e', `
    const fs = require('node:fs');
    const link = fs.linkSync;
    fs.linkSync = (source, target) => {
      link(source, target);
      if (target.includes('/sources/events/')) {
        fs.writeSync(1, 'capture-published\\n');
        fs.readFileSync(0);
      }
    };
    const { createVault } = require(${JSON.stringify(path.join(repo, 'lib/vault/store'))});
    const result = createVault(process.argv[1], 'assistant').log({
      key: 'fixture:concurrent', kind: 'note', title: 'Concurrent fixture', body: 'Maplewheel capture fixture.',
    });
    if (result.state !== 'committed') process.exitCode = 1;
  `, vaultRoot]);
  const captureExit = once(capture, 'exit');
  try {
    assert.equal(await firstOutputLine(capture), 'capture-published');
    const duringCapture = snapshotTree(vaultRoot);
    assert.ok([...duringCapture.keys()].some(name => /^\.00system\/stage-.*\.tmp$/.test(name)));
    assert.equal((await search('maplewheel')).state, 'matched');
    assert.equal((await search('quillfern')).state, 'matched');
    assert.deepEqual(snapshotTree(vaultRoot), duringCapture);
  } finally {
    capture.stdin.end();
  }
  assert.deepEqual(await captureExit, [0, null]);
  const afterCapture = snapshotTree(vaultRoot);
  assert.equal(afterCapture.get('.00system/recall.sqlite'), before.get('.00system/recall.sqlite'));
  assert.equal((await search('maplewheel')).state, 'matched');
  assert.deepEqual(snapshotTree(vaultRoot), afterCapture);

  const revoked = gatewayCommand('revoke', '--state', stateDir, '--root', vaultRoot, '--caller', 'remote-reader');
  assert.equal(revoked.status, 0, revoked.stderr);
  const denied = await rpc('maplewheel');
  assert.equal(denied.status, 401);
  assert.deepEqual(JSON.parse(denied.text), { error: 'revoked' });
});

test('install-units dry run matches fixture output and only passes a tunnel token path', t => {
  const { top, vaultRoot, stateDir } = makeTempWorkspace(t);
  const unitDir = path.join(top, 'units');
  const tokenPath = path.join(top, 'token file %s');
  fs.writeFileSync(tokenPath, 'fixture-token-never-inline');
  const args = [
    'install-units', '--live', '--root', vaultRoot, '--state', stateDir,
    '--port', '48271', '--public-host', 'memory.example.com', '--access-team', 'example.cloudflareaccess.com',
    '--access-aud', 'test-aud-123', '--allow', 'owner@example.com=remote-reader',
    '--token-file', tokenPath, '--unit-dir', unitDir,
  ];
  const dryRun = gatewayCommand(...args, '--dry-run');
  assert.equal(dryRun.status, 0, dryRun.stderr);
  assert.equal(fs.existsSync(unitDir), false);
  const installed = gatewayCommand(...args);
  assert.equal(installed.status, 0, installed.stderr);
  assert.equal(installed.stdout, dryRun.stdout);
  const gateway = fs.readFileSync(path.join(unitDir, '00system-gateway.service'), 'utf8');
  const tunnel = fs.readFileSync(path.join(unitDir, '00system-cloudflared.service'), 'utf8');
  for (const unit of [gateway, tunnel]) {
    assert.match(unit, /^Restart=on-failure$/m);
    assert.match(unit, /^ExecStart=:/m);
    assert.doesNotMatch(unit, /fixture-token-never-inline|expires-at/);
  }
  assert.match(gateway, /"gateway" "run-sandboxed" "--live"/);
  assert.ok(tunnel.includes(`"--token-file" "${tokenPath.replace('%', '%%')}"`));
  assert.equal(gatewayCommand(...args).status, 0);
});

test('install-units rejects relative mounts and token paths that resolve inside a mount', t => {
  const { top, vaultRoot, stateDir } = makeTempWorkspace(t);
  const unitDir = path.join(top, 'units');
  const token = path.join(top, 'outside-token');
  fs.writeFileSync(token, 'fixture-token');
  const install = (root, state, tokenFile) => gatewayCommand(
    'install-units', '--live', '--root', root, '--state', state,
    '--port', '48271', '--public-host', 'memory.example.com', '--access-team', 'example.cloudflareaccess.com',
    '--access-aud', 'test-aud-123', '--allow', 'owner@example.com=remote-reader',
    '--token-file', tokenFile, '--unit-dir', unitDir,
  );

  const relativeRoot = install('./vault', stateDir, token);
  assert.equal(relativeRoot.status, 1);
  assert.match(relativeRoot.stderr, /absolute path for --root/);
  const relativeState = install(vaultRoot, './state', token);
  assert.equal(relativeState.status, 1);
  assert.match(relativeState.stderr, /absolute path for --state/);

  for (const dir of [vaultRoot, stateDir]) {
    fs.mkdirSync(dir, { mode: 0o700 });
    const insideToken = path.join(dir, 'token');
    fs.writeFileSync(insideToken, 'fixture-token');
    const fileAlias = path.join(top, 'alias-file');
    const dirAlias = path.join(top, 'alias-dir');
    fs.symlinkSync(insideToken, fileAlias);
    fs.symlinkSync(dir, dirAlias);
    for (const alias of [fileAlias, path.join(dirAlias, 'token'), path.join(dirAlias, 'future/token')]) {
      const result = install(vaultRoot, stateDir, alias);
      assert.equal(result.status, 1);
      assert.match(result.stderr, /outside the vault and gateway state directory/);
    }
    fs.unlinkSync(fileAlias);
    fs.unlinkSync(dirAlias);
  }
  assert.equal(fs.existsSync(unitDir), false);
});

test('deploy-cf refuses live receipt or non-empty token file, and teardown-cf surfaces revoke_tokens failures (issue #10)', async t => {
  const { top } = makeTempWorkspace(t);
  const receiptPath = path.join(top, 'receipt.json');
  const tokenPath = path.join(top, 'tunnel-token');
  let networkCalls = 0;
  const noopClient = {
    request: async () => { networkCalls++; return []; },
    requestFull: async () => { networkCalls++; return { result: [] }; },
  };
  const baseDeploy = {
    client: noopClient,
    zoneName: 'example.com',
    hostname: 'memory-new.example.com',
    tunnelName: 'tunnel-new',
    originUrl: 'http://127.0.0.1:48271',
    allowedEmail: 'owner@example.com',
    receiptPath,
    tunnelTokenPath: tokenPath,
    live: true,
  };

  // Live receipt (torn_down: false) is refused before any API call.
  fs.writeFileSync(receiptPath, JSON.stringify({ hostname: 'memory-old.example.com', torn_down: false }));
  await assert.rejects(() => deployProbeResources(baseDeploy), /Refusing to overwrite live receipt/);
  assert.equal(networkCalls, 0);

  // Torn-down receipt is allowed, but a non-empty tunnel token file is still refused.
  fs.writeFileSync(receiptPath, JSON.stringify({ hostname: 'memory-old.example.com', torn_down: true }));
  fs.writeFileSync(tokenPath, 'existing-tunnel-token');
  await assert.rejects(() => deployProbeResources(baseDeploy), /Refusing to overwrite non-empty tunnel token file/);
  assert.equal(networkCalls, 0);
  assert.equal(fs.readFileSync(tokenPath, 'utf8'), 'existing-tunnel-token');

  // teardown-cf surfaces revoke_tokens failure in results without blocking torn_down when resources delete.
  const teardownReceipt = path.join(top, 'teardown-receipt.json');
  const liveReceipt = {
    schema: 1,
    account_id: 'acc-1',
    zone_id: 'zone-1',
    hostname: 'memory.example.com',
    access_app_id: 'app-1',
    access_policy_id: 'pol-1',
    tunnel_id: 'tun-1',
    dns_record_id: 'dns-1',
    torn_down: false,
  };
  fs.writeFileSync(teardownReceipt, JSON.stringify(liveReceipt));
  const mockClient = {
    request: async (method, endpoint) => {
      if (method === 'POST' && endpoint.endsWith('/revoke_tokens')) {
        const err = new Error('edge timeout');
        err.status = 502;
        throw err;
      }
      return {};
    },
  };
  const res = await teardownProbeResources({ client: mockClient, receipt: liveReceipt, receiptPath: teardownReceipt });
  assert.equal(res.dns, 'deleted');
  assert.equal(res.access_app, 'deleted');
  assert.equal(res.tunnel, 'deleted');
  assert.equal(res.revoke_tokens, 'failed');
  assert.equal(res.warnings.length, 1);
  assert.equal(res.warnings[0].resource, 'revoke_tokens');
  assert.match(res.warnings[0].message, /24h|edge timeout/);
  assert.equal(JSON.parse(fs.readFileSync(teardownReceipt, 'utf8')).torn_down, true);

  // Concurrent deploy on the same receipt/token path is refused while first is in flight.
  fs.rmSync(receiptPath, { force: true });
  fs.rmSync(tokenPath, { force: true });
  let releaseFirst;
  const firstEntered = new Promise(resolve => {
    const slowClient = {
      request: async () => {
        resolve();
        await new Promise(r => { releaseFirst = r; });
        return [];
      },
      requestFull: async () => ({ result: [] }),
    };
    baseDeploy._slowPromise = deployProbeResources({ ...baseDeploy, client: slowClient }).catch(() => {});
  });
  await firstEntered;
  await assert.rejects(() => deployProbeResources(baseDeploy), /Another deploy is already using/);
  releaseFirst();
  await baseDeploy._slowPromise;

  // Leftover zero-byte lock files from an interrupted deploy (e.g. Ctrl-C / SIGKILL) do not block retries.
  assert.equal(fs.existsSync(`${receiptPath}.deploy.lock`), true);
  assert.equal(fs.statSync(`${receiptPath}.deploy.lock`).size, 0);
  await assert.rejects(() => deployProbeResources(baseDeploy), /Cloudflare zone not found/);

  // Symlinked parent with .. resolves to the real filesystem parent for both lock and write.
  const relDir = path.join(top, 'releases', 'v1');
  const relPriv = path.join(top, 'releases', 'private');
  fs.mkdirSync(relDir, { recursive: true });
  fs.mkdirSync(relPriv, { recursive: true });
  const currentLink = path.join(top, 'current');
  fs.symlinkSync(relDir, currentLink);
  const dotdotToken = `${currentLink}/../private/token`;
  await assert.rejects(
    () => deployProbeResources({ ...baseDeploy, receiptPath: path.join(relPriv, 'rec.json'), tunnelTokenPath: dotdotToken }),
    /Cloudflare zone not found/,
  );
  assert.equal(fs.existsSync(path.join(relPriv, 'token.deploy.lock')), true);

  // Missing real parent must fail with ENOENT and never fall back to a lexical sibling directory.
  const lexicalMissingReal = path.join(top, 'missing-real');
  fs.mkdirSync(lexicalMissingReal, { recursive: true });
  await assert.rejects(
    () => deployProbeResources({ ...baseDeploy, receiptPath: path.join(relPriv, 'rec2.json'), tunnelTokenPath: `${currentLink}/../missing-real/token` }),
    /ENOENT/,
  );
  await assert.rejects(
    () => deployProbeResources({ ...baseDeploy, receiptPath: path.join(relPriv, 'rec2.json'), tunnelTokenPath: `${top}/missing-dir/../token` }),
    /ENOENT/,
  );
  assert.equal(fs.readdirSync(lexicalMissingReal).length, 0);
  await assert.rejects(
    () => deployProbeResources({ ...baseDeploy, receiptPath: `${relPriv}/rec/`, tunnelTokenPath: `${relPriv}/tok` }),
    /Refusing non-regular output path/,
  );

  // Teardown error still surfaces revoke_tokens warning in the thrown message.
  const bothFailClient = {
    request: async (method, endpoint) => {
      if (method === 'POST' && endpoint.endsWith('/revoke_tokens')) {
        const err = new Error('revoke down');
        err.status = 503;
        throw err;
      }
      if (method === 'DELETE' && endpoint.includes('/cfd_tunnel/')) {
        const err = new Error('tunnel delete failed');
        err.status = 500;
        throw err;
      }
      return {};
    },
  };
  await assert.rejects(
    () => teardownProbeResources({ client: bothFailClient, receipt: liveReceipt, receiptPath: teardownReceipt }),
    /tunnel delete failed.*warnings:.*revoke_tokens.*revoke down/,
  );
});

test('stableEntryPath prefers sibling current/index.js for release-layout installs', t => {
  const { stableEntryPath } = require('../lib/gateway/units');
  const { top } = makeTempWorkspace(t);
  const relDir = path.join(top, 'releases', 'abc123');
  fs.mkdirSync(relDir, { recursive: true });
  const entry = path.join(relDir, 'index.js');
  fs.writeFileSync(entry, '// entry\n');
  // Without current symlink, returns resolved release path.
  assert.equal(stableEntryPath(entry), entry);
  // With current symlink pointing at the same release, returns current/index.js.
  fs.symlinkSync(relDir, path.join(top, 'current'));
  assert.equal(stableEntryPath(entry), path.join(top, 'current', 'index.js'));
});
