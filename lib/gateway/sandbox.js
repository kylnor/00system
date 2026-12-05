'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { openRoot, rootPath } = require('../vault/files');
const { assertSyntheticProbeVault, assertOutsideHome } = require('./probe-vault');

const REPO_ROOT = path.resolve(__dirname, '../..');
const SYSTEM_RO_BINDS = [
  '/usr',
  '/lib',
  '/lib64',
  '/etc/ssl',
  '/etc/ca-certificates',
  '/etc/resolv.conf',
  '/etc/hosts',
  '/etc/nsswitch.conf',
];

function contains(parent, child) {
  return child === parent || child.startsWith(parent + path.sep);
}

function gatewayPaths(vaultRoot, stateDir, live) {
  if (!live) {
    assertSyntheticProbeVault(vaultRoot);
    assertOutsideHome(stateDir);
  }
  const { root: vault } = openRoot(vaultRoot, false);
  const state = rootPath(stateDir, false);
  if (contains(vault, state) || contains(state, vault) || contains(state, path.resolve(os.homedir()))) {
    throw new Error('Gateway state must be a dedicated directory separate from the vault and home.');
  }
  // Apply the state directory's ancestor rules and require a private index itself.
  const indexDir = rootPath(path.join(state, 'index'), true);
  if ((fs.lstatSync(indexDir).mode & 0o777) !== 0o700) {
    throw new Error('Gateway index directory must have mode 0700.');
  }
  return { vault, state, indexDir };
}

function buildSandboxArgs({
  vaultRoot,
  stateDir,
  live = false,
  repoRoot = REPO_ROOT,
  nodePath = process.execPath,
  serveArgs = [],
  unshareNet = false,
}) {
  const { vault, state, indexDir } = gatewayPaths(vaultRoot, stateDir, live);
  const args = ['--die-with-parent', '--unshare-pid', '--unshare-ipc', '--new-session'];
  if (unshareNet) args.push('--unshare-net');

  for (const sysPath of SYSTEM_RO_BINDS) {
    if (fs.existsSync(sysPath)) args.push('--ro-bind', sysPath, sysPath);
  }

  args.push('--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp');
  for (const entry of ['index.js', 'package.json', 'lib', 'templates', 'node_modules']) {
    args.push('--ro-bind', path.join(repoRoot, entry), path.join('/app', entry));
  }

  // Bind the state directory so atomic revocation replacements are visible.
  // SQLite's dedicated index is the only writable host mount.
  args.push('--ro-bind', state, '/state', '--bind', indexDir, '/state/index');
  if (live) {
    args.push('--perms', '0700', '--tmpfs', '/vault');
    for (const entry of ['vault.json', 'atlas', 'sources', 'crew']) {
      args.push('--ro-bind', path.join(vault, entry), path.join('/vault', entry));
    }
    args.push('--remount-ro', '/vault');
  } else {
    args.push('--ro-bind', vault, '/vault');
  }

  args.push(
    '--ro-bind', fs.realpathSync(nodePath), '/runtime/node',
    '--chdir', '/tmp',
    '--clearenv',
    '--setenv', 'PATH', '/usr/bin:/bin',
    '--setenv', 'HOME', '/nonexistent',
    '--setenv', 'NODE_ENV', 'production',
    '--', '/runtime/node', ...serveArgs,
  );
  return args;
}

function assertLiveSandbox(root, state) {
  if (root !== '/vault' || state !== '/state' || process.env.HOME !== '/nonexistent') {
    throw new Error('Use gateway run-sandboxed --live to serve a live vault.');
  }
  const mounts = fs.readFileSync('/proc/self/mountinfo', 'utf8').split('\n').map(line => line.split(' '));
  for (const target of ['/vault', '/vault/vault.json', '/vault/atlas', '/vault/sources', '/vault/crew', '/state']) {
    if (!mounts.some(fields => fields[4] === target && fields[5].split(',').includes('ro'))) {
      throw new Error('Live gateway requires read-only sandbox mounts.');
    }
  }
}

function buildGatewaySandboxArgs({
  vaultRoot,
  stateDir,
  live = false,
  host = '127.0.0.1',
  port,
  publicHost,
  accessTeamDomain,
  accessAudience,
  allowEntries,
  allowLoopbackHost = false,
  expiresAt,
  repoRoot = REPO_ROOT,
  nodePath = process.execPath,
}) {
  const serveArgs = [
    '/app/index.js', 'gateway', 'serve',
    '--root', '/vault',
    '--state', '/state',
    '--host', host,
    '--port', String(port),
    '--access-team', accessTeamDomain,
    '--access-aud', accessAudience,
  ];
  if (live) serveArgs.push('--live');
  if (publicHost) serveArgs.push('--public-host', publicHost);
  if (allowLoopbackHost) serveArgs.push('--allow-loopback-host');
  if (expiresAt) serveArgs.push('--expires-at', expiresAt);
  for (const entry of allowEntries) serveArgs.push('--allow', entry);
  return buildSandboxArgs({ vaultRoot, stateDir, live, repoRoot, nodePath, serveArgs });
}

const CLEAN_SANDBOX_ENV = Object.freeze({ PATH: '/usr/bin:/bin' });

function spawnSandboxedGateway(options, spawnOptions = {}) {
  const args = buildGatewaySandboxArgs(options);
  return spawn('/usr/bin/bwrap', args, {
    stdio: ['ignore', 'pipe', 'pipe'],
    ...spawnOptions,
    env: { ...CLEAN_SANDBOX_ENV },
  });
}

module.exports = {
  CLEAN_SANDBOX_ENV,
  assertLiveSandbox,
  buildSandboxArgs,
  gatewayPaths,
  spawnSandboxedGateway,
};
