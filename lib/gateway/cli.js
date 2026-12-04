'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { seedProbeVault } = require('./probe-vault');
const { createGatewayServer } = require('./server');
const { spawnSandboxedGateway } = require('./sandbox');
const { initRevocationState, revokeInState, revokeVaultCaller } = require('./revocation');
const {
  readScopedTokenFromEnvFile,
  createCloudflareClient,
  deployProbeResources,
  createProbeDns,
  revokeEdgeTokens,
  teardownProbeResources,
} = require('./cloudflare');

const { openRoot } = require('../vault/files');
const { ensureSynthRegistered } = require('../vault/connect');
const { installUnits } = require('./units');

const USAGE = `00system gateway: read-only Cloudflare Access MCP gateway

  00system gateway seed-probe --root /tmp/probe/vault --state /tmp/probe/state [--caller remote-chatgpt]
  00system gateway register --root <vault> --caller <name>
  00system gateway init-state --state <dir>
  00system gateway run-sandboxed --root <vault> --state <dir> --port <port>
                                --public-host <host> --access-team <team> --access-aud <aud>
                                --allow <email>=<caller> [--live] [--expires-at <iso>]
  00system gateway install-units <run-sandboxed flags> --token-file <path>
                                 [--cloudflared <path>] [--unit-dir <path>] [--dry-run]
  00system gateway revoke --state <dir> [--root <vault> --caller <name>]
                          [--email <email>] [--sub <subject>] [--before <unix_sec>] [--all]
  00system gateway deploy-cf --zone example.com --hostname memory.example.com
                             --tunnel 00system-memory --origin http://127.0.0.1:<port>
                             --email <email> --receipt <file> --token-file <file> --state <dir>
                             --token-env <file> [--create-dns] [--live] [--expires-at <iso>]
                             [--redirect-uri <https-uri> ...]
  00system gateway create-dns-cf --receipt <file> --token-env <file>
  00system gateway revoke-cf --receipt <file> --state <dir> --token-env <file> [--root <vault> --caller <name>]
  00system gateway teardown-cf --receipt <file> --token-env <file>
`;

const launchFlags = 'root state host port public-host access-team access-aud allow allow-loopback-host live expires-at';
const allowedFlags = {
  'seed-probe': 'root state caller',
  register: 'root caller',
  'init-state': 'state',
  serve: launchFlags,
  'run-sandboxed': launchFlags,
  'install-units': launchFlags + ' token-file unit-dir cloudflared dry-run',
  revoke: 'root state caller email sub before all',
  'deploy-cf': 'zone hostname tunnel origin email receipt token-file state token-env create-dns live expires-at redirect-uri',
  'create-dns-cf': 'receipt token-env',
  'revoke-cf': 'receipt state root caller token-env',
  'teardown-cf': 'receipt token-env',
};
const booleans = new Set(['all', 'allow-loopback-host', 'create-dns', 'live', 'dry-run']);
const repeatable = new Set(['allow', 'redirect-uri']);

function parseFlags(action, args) {
  if (!Object.hasOwn(allowedFlags, action)) {
    throw new Error(`Unknown gateway command: ${action}. See 00system gateway --help.`);
  }
  const allowed = new Set(allowedFlags[action].split(' '));
  const flags = Object.create(null);
  for (let i = 0; i < args.length; i++) {
    const key = args[i].startsWith('--') ? args[i].slice(2) : '';
    if (!allowed.has(key)) throw new Error(`Unknown gateway option: ${args[i]}`);
    if (Object.hasOwn(flags, key) && !repeatable.has(key)) throw new Error(`Duplicate option --${key}.`);
    if (booleans.has(key)) {
      flags[key] = true;
      continue;
    }
    const next = args[++i];
    if (!next || next.startsWith('--')) throw new Error(`Missing value for --${key}`);
    if (repeatable.has(key)) (flags[key] ??= []).push(next);
    else flags[key] = next;
  }
  return flags;
}

function launchOptions(flags, { requirePort = false, fixedPort = false } = {}) {
  for (const flag of ['root', 'state', 'access-team', 'access-aud', ...(requirePort ? ['port'] : [])]) {
    if (!flags[flag]) throw new Error(`Specify --${flag}.`);
  }
  const port = Number(flags.port ?? 0);
  if (!Number.isInteger(port) || port < (fixedPort ? 1 : 0) || port > 65535) throw new Error('Invalid --port.');
  const host = flags.host || '127.0.0.1';
  if (!['127.0.0.1', '::1'].includes(host)) throw new Error('Gateway host must use a loopback IP.');
  const publicHost = flags['public-host'];
  if (!publicHost && !flags['allow-loopback-host']) throw new Error('Specify --public-host.');
  if (flags['expires-at'] && !Number.isFinite(Date.parse(flags['expires-at']))) throw new Error('Invalid --expires-at.');

  const allowEntries = flags.allow ?? [];
  return {
    vaultRoot: flags.root,
    stateDir: flags.state,
    live: Boolean(flags.live),
    host,
    port,
    publicHost,
    accessTeamDomain: flags['access-team'],
    accessAudience: flags['access-aud'],
    allowEntries,
    allowedUsers: parseAllowUsers(allowEntries),
    allowLoopbackHost: Boolean(flags['allow-loopback-host']),
    expiresAt: flags['expires-at'],
  };
}

function parseAllowUsers(entries) {
  const map = new Map();
  for (const item of entries) {
    const eq = item.indexOf('=');
    if (eq <= 0 || eq === item.length - 1) {
      throw new Error(`Invalid --allow mapping (expected email=caller): ${item}`);
    }
    const email = item.slice(0, eq).trim().toLowerCase();
    const caller = item.slice(eq + 1).trim();
    if (!email || !caller || map.has(email)) throw new Error('Invalid or duplicate --allow mapping.');
    map.set(email, caller);
  }
  if (map.size === 0) throw new Error('At least one --allow email=caller mapping is required.');
  return map;
}

async function main(args) {
  if (!args.length || args[0] === '--help' || args[0] === '-h') {
    process.stdout.write(USAGE);
    return;
  }
  const [action, ...rest] = args;
  if (rest.length === 1 && ['--help', '-h'].includes(rest[0])) {
    process.stdout.write(USAGE);
    return;
  }
  const flags = parseFlags(action, rest);

  if (action === 'seed-probe') {
    if (!flags.root || !flags.state) throw new Error('seed-probe requires --root and --state.');
    const result = await seedProbeVault({
      vaultRoot: flags.root,
      stateDir: flags.state,
      callerName: flags.caller || 'remote-chatgpt',
    });
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return;
  }

  if (action === 'register') {
    if (!flags.root || !flags.caller) throw new Error('register requires --root and --caller.');
    const { root, strictPerms } = openRoot(flags.root);
    const result = ensureSynthRegistered(root, flags.caller, strictPerms, { readOnly: true });
    process.stdout.write(JSON.stringify({ caller: flags.caller, ...result }) + '\n');
    return;
  }

  if (action === 'init-state') {
    if (!flags.state) throw new Error('init-state requires --state.');
    process.stdout.write(JSON.stringify(initRevocationState(flags.state)) + '\n');
    return;
  }

  if (action === 'serve') {
    const options = launchOptions(flags);
    const server = createGatewayServer({
      ...options,
      onAudit(event) {
        process.stderr.write(JSON.stringify({ ts: new Date().toISOString(), ...event }) + '\n');
      },
    });
    const bound = await server.start();
    process.stdout.write(JSON.stringify({ state: 'listening', host: bound.host, port: bound.port }) + '\n');
    const shutdown = () => {
      server.stop().finally(() => process.exit(0));
    };
    process.once('SIGINT', shutdown);
    process.once('SIGTERM', shutdown);
    return;
  }

  if (action === 'install-units') {
    const options = launchOptions(flags, { requirePort: true, fixedPort: true });
    const gatewayArgs = Object.entries(flags).flatMap(([key, value]) => {
      if (!launchFlags.split(' ').includes(key)) return [];
      if (value === true) return [`--${key}`];
      const values = Array.isArray(value) ? value : [value];
      return values.flatMap(arg => [`--${key}`, arg]);
    });
    const units = installUnits({
      gatewayArgs, root: options.vaultRoot, state: options.stateDir,
      tokenFile: flags['token-file'], unitDir: flags['unit-dir'],
      cloudflared: flags.cloudflared, dryRun: flags['dry-run'],
    });
    for (const [name, content] of Object.entries(units)) process.stdout.write(`# ${name}\n${content}\n`);
    return;
  }

  if (action === 'run-sandboxed') {
    const options = launchOptions(flags, { requirePort: true });
    const child = spawnSandboxedGateway(options, { stdio: 'inherit' });
    const forward = sig => child.kill(sig);
    process.once('SIGINT', () => forward('SIGINT'));
    process.once('SIGTERM', () => forward('SIGTERM'));
    await new Promise((resolve, reject) => {
      child.once('error', reject);
      child.once('exit', (code, signal) => {
        if (code || (signal && !['SIGINT', 'SIGTERM'].includes(signal))) process.exitCode = code || 1;
        resolve();
      });
    });
    return;
  }

  if (action === 'revoke') {
    if (!flags.state) throw new Error('revoke requires --state.');
    if (Boolean(flags.root) !== Boolean(flags.caller)) {
      throw new Error('revoke requires both --root and --caller together when revoking a vault caller.');
    }
    const stateFile = path.join(flags.state, 'revocation.json');
    const hasStateSelector = flags.all || flags.email || flags.sub || flags.before !== undefined;
    const stateResult = flags.caller && !hasStateSelector ? null : revokeInState(stateFile, {
      all: Boolean(flags.all),
      email: flags.email,
      sub: flags.sub,
      before: flags.before !== undefined ? Number(flags.before) : undefined,
    });
    let vaultResult = null;
    if (flags.root && flags.caller) {
      vaultResult = revokeVaultCaller(flags.root, flags.caller);
    }
    process.stdout.write(JSON.stringify({ revocation: stateResult, vault: vaultResult }, null, 2) + '\n');
    return;
  }

  if (action === 'deploy-cf') {
    for (const req of ['zone', 'hostname', 'tunnel', 'origin', 'email', 'receipt', 'token-file', 'state']) {
      if (!flags[req]) throw new Error(`deploy-cf requires --${req}.`);
    }
    const token = readScopedTokenFromEnvFile(flags['token-env']);
    const client = createCloudflareClient({ token });
    const { receipt } = await deployProbeResources({
      client,
      zoneName: flags.zone,
      hostname: flags.hostname,
      tunnelName: flags.tunnel,
      originUrl: flags.origin,
      allowedEmail: flags.email,
      receiptPath: flags.receipt,
      tunnelTokenPath: flags['token-file'],
      stateDir: flags.state,
      live: Boolean(flags.live),
      expiresAt: flags['expires-at'],
      redirectUris: flags['redirect-uri'],
    });
    const finalReceipt = flags['create-dns']
      ? await createProbeDns({ client, receipt, receiptPath: flags.receipt })
      : receipt;
    process.stdout.write(JSON.stringify(finalReceipt, null, 2) + '\n');
    return;
  }

  if (action === 'create-dns-cf') {
    if (!flags.receipt) throw new Error('create-dns-cf requires --receipt.');
    const token = readScopedTokenFromEnvFile(flags['token-env']);
    const client = createCloudflareClient({ token });
    const receipt = JSON.parse(fs.readFileSync(flags.receipt, 'utf8'));
    const updated = await createProbeDns({ client, receipt, receiptPath: flags.receipt });
    process.stdout.write(JSON.stringify(updated, null, 2) + '\n');
    return;
  }

  if (action === 'revoke-cf') {
    if (!flags.receipt || !flags.state) throw new Error('revoke-cf requires --receipt and --state.');
    if (Boolean(flags.root) !== Boolean(flags.caller)) {
      throw new Error('revoke-cf requires both --root and --caller together when revoking a vault caller.');
    }
    // Always revoke local gateway state FIRST, then attempt vault caller and edge independently.
    const local = revokeInState(path.join(flags.state, 'revocation.json'), { all: true });
    let vault = null;
    let vaultError = null;
    if (flags.root && flags.caller) {
      try {
        vault = revokeVaultCaller(flags.root, flags.caller);
      } catch (error) {
        vaultError = error.message;
        process.exitCode = 1;
      }
    }
    let edge = null;
    let edgeError = null;
    try {
      const token = readScopedTokenFromEnvFile(flags['token-env']);
      const client = createCloudflareClient({ token });
      const receipt = JSON.parse(fs.readFileSync(flags.receipt, 'utf8'));
      edge = await revokeEdgeTokens({ client, receipt });
    } catch (error) {
      edgeError = error.message;
      process.exitCode = 1;
    }
    process.stdout.write(JSON.stringify({ local, vault, vault_error: vaultError, edge, edge_error: edgeError }, null, 2) + '\n');
    return;
  }

  if (action === 'teardown-cf') {
    if (!flags.receipt) throw new Error('teardown-cf requires --receipt.');
    const token = readScopedTokenFromEnvFile(flags['token-env']);
    const client = createCloudflareClient({ token });
    const receipt = JSON.parse(fs.readFileSync(flags.receipt, 'utf8'));
    const result = await teardownProbeResources({ client, receipt, receiptPath: flags.receipt });
    process.stdout.write(JSON.stringify(result, null, 2) + '\n');
    return;
  }

  throw new Error(`Unknown gateway command: ${action}. See 00system gateway --help.`);
}

module.exports = { main };
