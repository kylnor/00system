'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const TOML = require('smol-toml');
const { VaultError, slug } = require('../vault/schema');
const { expandHome } = require('../config');
const { renameWithRetry } = require('../platform');
const {
  connectHarness,
  normalizeTarget,
  isZeroSystemServer,
  upsertCodexToml,
} = require('../vault/connect');
const {
  readScopedTokenFromEnvFile,
  createCloudflareClient,
} = require('../gateway/cloudflare');

const DEFAULT_REMOTE_NODE = '/usr/bin/node';
const DEFAULT_REMOTE_INDEX = '/usr/local/lib/00system/current/index.js';
const DEFAULT_GATEWAY_RECEIPT = path.join(os.homedir(), '.config', '00system-gateway', 'cloudflare.json');
const DEFAULT_GATEWAY_TOKEN_ENV = path.join(os.homedir(), '.config', '00system-gateway', 'cloudflare.env');

const MCP_INIT_PAYLOAD = JSON.stringify({
  jsonrpc: '2.0',
  id: 1,
  method: 'initialize',
  params: {
    protocolVersion: '2024-11-05',
    capabilities: {},
    clientInfo: { name: '00system-zero-connect', version: '1.0' },
  },
}) + '\n';

function shellSingleQuote(value) {
  const str = String(value);
  if (/[\0\r\n]/.test(str)) {
    throw new VaultError('Path contains unsupported control characters.');
  }
  return `'${str.replace(/'/g, "'\"'\"'")}'`;
}

const OS_ROOT_SYMLINK_DIRS = new Set(['/var', '/tmp', '/etc', '/home']);

function isInsideDir(targetPath, dirPath) {
  const rel = path.relative(path.resolve(dirPath), path.resolve(targetPath));
  return rel === '' || (!rel.startsWith('..') && !path.isAbsolute(rel));
}

function assertNoSymlinkPath(targetPath, baseDir = null) {
  const resolved = path.resolve(targetPath);
  const home = path.resolve(os.homedir());
  const anchor = baseDir && isInsideDir(resolved, baseDir)
    ? path.resolve(baseDir)
    : (isInsideDir(resolved, home) ? home : null);

  const chain = [];
  let cursor = resolved;
  while (true) {
    chain.push(cursor);
    if (anchor && cursor === anchor) break;
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }
  chain.reverse();
  for (const segment of chain) {
    if (anchor && segment === anchor) continue;
    if (!anchor && OS_ROOT_SYMLINK_DIRS.has(segment)) continue;
    let stat;
    try {
      stat = fs.lstatSync(segment);
    } catch (err) {
      if (err && err.code === 'ENOENT') continue;
      throw err;
    }
    if (stat.isSymbolicLink()) {
      throw new VaultError(`Refusing to follow symlink path: ${segment}`);
    }
  }
}

function lstatIfPresent(filePath) {
  try {
    return fs.lstatSync(filePath);
  } catch (err) {
    if (err && err.code === 'ENOENT') return null;
    throw err;
  }
}

function atomicWrite(filePath, content, mode = 0o600, baseDir = null) {
  assertNoSymlinkPath(filePath, baseDir);
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  assertNoSymlinkPath(filePath, baseDir);

  let backupPath = null;
  let effectiveMode = mode;
  const existingStat = lstatIfPresent(filePath);
  if (existingStat) {
    if (existingStat.isSymbolicLink() || !existingStat.isFile()) {
      throw new VaultError(`Refusing to overwrite non-regular file: ${filePath}`);
    }
    effectiveMode = existingStat.mode & 0o777;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backupPath = `${filePath}.before-00system-${stamp}-${randomUUID().slice(0, 8)}`;
    const existingBytes = fs.readFileSync(filePath);
    const bfd = fs.openSync(backupPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeFileSync(bfd, existingBytes);
      fs.fsyncSync(bfd);
    } finally {
      fs.closeSync(bfd);
    }
  }

  const staged = path.join(dir, `.${path.basename(filePath)}.${randomUUID()}.tmp`);
  try {
    const fd = fs.openSync(staged, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, effectiveMode);
    try {
      fs.writeFileSync(fd, content, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    renameWithRetry(staged, filePath);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return backupPath;
}

function isZeroSystemSshServer(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  if (typeof entry.command !== 'string' || path.basename(entry.command).toLowerCase() !== 'ssh') return false;
  const args = Array.isArray(entry.args) ? entry.args.filter(a => typeof a === 'string') : [];
  const memIdx = args.indexOf('memory');
  return memIdx >= 0 && args[memIdx + 1] === 'stdio' && args.includes('--root');
}

function isAnyZeroSystemServer(entry) {
  return isZeroSystemServer(entry) || isZeroSystemSshServer(entry);
}

function validateSshTarget(raw) {
  const value = String(raw || '').trim();
  if (!value || value.length > 253 || value.startsWith('-') || !/^[A-Za-z0-9._@-]+$/.test(value)) {
    throw new VaultError(`Invalid SSH target '${raw}'. Use a hostname or user@host (letters, digits, ., _, -, @).`);
  }
  return value;
}

function validateRemotePath(raw, label) {
  const value = String(raw || '').trim();
  if (!value || !value.startsWith('/') || !/^\/[A-Za-z0-9._/@~+-]+$/.test(value)) {
    throw new VaultError(`Invalid ${label} '${raw}'. Pass an absolute POSIX path without spaces or shell characters.`);
  }
  return value;
}

function validateIdentityPath(raw) {
  if (!raw) return null;
  const expanded = path.resolve(expandHome(String(raw)));
  if (expanded.startsWith('-') || /[\0\r\n'"]/.test(expanded)) {
    throw new VaultError(`Invalid SSH identity path '${raw}'.`);
  }
  return expanded;
}

function validateCaller(raw, fallback) {
  const value = String(raw || fallback || '').trim().toLowerCase();
  if (!value || !slug.safeParse(value).success) {
    throw new VaultError(`Invalid caller '${raw}'. Use lowercase letters, digits, hyphens, or underscores.`);
  }
  return value;
}

function validateHttpsUri(raw, { label = 'redirect URI', rejectWildcard = false } = {}) {
  const value = String(raw || '').trim();
  if (!value || /\s/.test(value)) {
    throw new VaultError(`Invalid ${label}: must be a valid HTTPS URL.`);
  }
  if (rejectWildcard && value.includes('*')) {
    throw new VaultError(`Invalid ${label}: wildcards are not allowed for this client.`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new VaultError(`Invalid ${label}: must be a valid HTTPS URL.`);
  }
  if (parsed.protocol !== 'https:' || parsed.username || parsed.password || parsed.hash) {
    throw new VaultError(`Invalid ${label}: must be an HTTPS URL without credentials or fragments.`);
  }
  return value;
}

function validateHostname(raw) {
  const value = String(raw || '').trim().toLowerCase();
  if (!value || value.length > 253 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/.test(value)) {
    throw new VaultError(`Invalid hostname '${raw}'.`);
  }
  return value;
}

function buildSshMcpEntry({
  target,
  remoteRoot,
  caller,
  identityPath = null,
  remoteNode = DEFAULT_REMOTE_NODE,
  remoteIndex = DEFAULT_REMOTE_INDEX,
}) {
  const args = [];
  if (identityPath) {
    args.push('-i', identityPath);
  }
  args.push(
    '-o', 'BatchMode=yes',
    '-T', target,
    remoteNode,
    '--no-warnings=ExperimentalWarning',
    remoteIndex,
    'memory', 'stdio',
    '--root', remoteRoot,
    '--caller', caller,
  );
  return { command: 'ssh', args };
}

function probeSshMcp(entry, { spawnImpl = spawnSync } = {}) {
  const res = spawnImpl(entry.command, entry.args, {
    input: MCP_INIT_PAYLOAD,
    encoding: 'utf8',
    timeout: 15000,
  });
  if (res.error) {
    throw new VaultError(`SSH MCP probe failed to launch: ${res.error.message}`);
  }
  const stdout = String(res.stdout || '');
  const firstLine = stdout.split(/\r?\n/).find(line => line.trim().startsWith('{'));
  if (!firstLine) {
    const stderr = String(res.stderr || '').trim();
    throw new VaultError(`SSH MCP probe did not return a JSON-RPC response (exit ${res.status}): ${stderr || 'no output'}`);
  }
  let parsed;
  try {
    parsed = JSON.parse(firstLine);
  } catch {
    throw new VaultError(`SSH MCP probe returned malformed JSON: ${firstLine.slice(0, 120)}`);
  }
  const serverName = parsed?.result?.serverInfo?.name;
  const serverVersion = parsed?.result?.serverInfo?.version || null;
  if (serverName !== '00system-memory') {
    throw new VaultError(`SSH MCP probe reached unexpected server '${serverName || 'unknown'}'.`);
  }
  return { ok: true, server_name: serverName, server_version: serverVersion };
}

function detectLocalHarnesses(homeDir = os.homedir()) {
  const found = [];
  if (lstatIfPresent(path.join(homeDir, '.claude.json')) || lstatIfPresent(path.join(homeDir, '.claude'))) {
    found.push('claude');
  }
  if (lstatIfPresent(path.join(homeDir, '.codex'))) {
    found.push('codex');
  }
  if (lstatIfPresent(path.join(homeDir, '.gemini', 'antigravity'))) {
    found.push('antigravity');
  }
  return found;
}

function connectLocal(vaultRoot, {
  harnesses = null,
  caller = null,
  capture = false,
  force = false,
  dryRun = false,
  homeDir = os.homedir(),
  pathsByHarness = null,
} = {}) {
  const rawList = harnesses !== null && harnesses !== undefined
    ? String(harnesses).split(',').map(s => s.trim()).filter(Boolean)
    : detectLocalHarnesses(homeDir);
  if (!rawList.length) {
    throw new VaultError(
      harnesses !== null && harnesses !== undefined
        ? '`--harnesses` must name at least one harness (claude, codex, or antigravity).'
        : 'No local harnesses detected. Pass `--harnesses claude,codex,antigravity` explicitly.',
    );
  }
  // Preflight and deduplicate all harness names before mutating anything.
  const targets = [...new Set(rawList.map(raw => normalizeTarget(raw)))];
  const results = [];
  for (const target of targets) {
    const res = connectHarness(target, {
      root: vaultRoot,
      synth: caller || undefined,
      noHooks: !capture,
      force: Boolean(force),
      dryRun: Boolean(dryRun),
      paths: pathsByHarness?.[target] || undefined,
    });
    results.push(res);
  }
  return {
    state: dryRun ? 'dry_run' : 'connected',
    mode: 'local',
    vault: vaultRoot,
    harnesses: results,
  };
}

function buildRemoteLauncherScript({
  target,
  mcpJsonPath,
  codexEntry,
}) {
  const quotedMcpPath = shellSingleQuote(mcpJsonPath);
  const codexArgsToml = JSON.stringify(codexEntry.args);
  const quotedCodexArgsFlag = shellSingleQuote(`mcp_servers.memory.args=${codexArgsToml}`);
  return `# 00system interactive launcher for remote machines (${target} vault over SSH)
_00system_should_prompt() {
  [[ -t 0 && -t 1 ]] || return 1
  local arg
  for arg in "$@"; do
    case "$arg" in
      -h|--help|-v|--version|-p|--print) return 1 ;;
    esac
  done
  return 0
}

_00system_choose() {
  if [[ "\${OOSYSTEM_CONNECT:-}" == "1" ]]; then
    return 0
  elif [[ "\${OOSYSTEM_CONNECT:-}" == "0" ]]; then
    return 1
  fi
  local reply=""
  printf "Connect to 00system (%s) or keep separate? [Y/n] " ${shellSingleQuote(target)}
  read -r reply
  case "$reply" in
    n|N|no|NO|separate|s|S) return 1 ;;
    *) return 0 ;;
  esac
}

claude() {
  if _00system_should_prompt "$@" && _00system_choose; then
    command claude --mcp-config ${quotedMcpPath} "$@"
  else
    command claude "$@"
  fi
}

codex() {
  if _00system_should_prompt "$@" && _00system_choose; then
    command codex \\
      -c 'mcp_servers.memory.command="ssh"' \\
      -c ${quotedCodexArgsFlag} \\
      "$@"
  else
    command codex "$@"
  fi
}
`;
}

function stageJsonMcpUpdate(filePath, entry, { force = false, baseDir = null } = {}) {
  assertNoSymlinkPath(filePath, baseDir);
  const stat = lstatIfPresent(filePath);
  let existing = {};
  if (stat) {
    if (!stat.isFile()) {
      throw new VaultError(`Refusing to read non-regular file: ${filePath}`);
    }
    const raw = fs.readFileSync(filePath, 'utf8').trim();
    if (raw) {
      try {
        existing = JSON.parse(raw);
      } catch (err) {
        throw new VaultError(`Invalid JSON in ${filePath}: ${err.message}`);
      }
    }
  }
  if (!existing || typeof existing !== 'object' || Array.isArray(existing)) {
    throw new VaultError(`Expected JSON object in ${filePath}.`);
  }
  const existingMemory = existing?.mcpServers?.memory;
  if (existingMemory && !isAnyZeroSystemServer(existingMemory) && !force) {
    throw new VaultError(
      `Existing mcpServers.memory in ${filePath} does not belong to 00system. Pass --force to replace it.`,
    );
  }
  const next = {
    ...existing,
    mcpServers: {
      ...(existing.mcpServers && typeof existing.mcpServers === 'object' && !Array.isArray(existing.mcpServers) ? existing.mcpServers : {}),
      memory: entry,
    },
  };
  return { path: filePath, content: JSON.stringify(next, null, 2) + '\n', mode: 0o600 };
}

function stageCodexTomlUpdate(filePath, entry, { force = false, baseDir = null } = {}) {
  assertNoSymlinkPath(filePath, baseDir);
  const stat = lstatIfPresent(filePath);
  let existing = '';
  if (stat) {
    if (!stat.isFile()) {
      throw new VaultError(`Refusing to read non-regular file: ${filePath}`);
    }
    existing = fs.readFileSync(filePath, 'utf8');
  }
  const parsedBefore = existing.trim() ? TOML.parse(existing) : {};
  const existingMemory = parsedBefore?.mcp_servers?.memory;
  const allowReplace = force || !existingMemory || isAnyZeroSystemServer(existingMemory);
  if (!allowReplace) {
    throw new VaultError(
      `Existing [mcp_servers.memory] in ${filePath} does not belong to 00system. Pass --force to replace it.`,
    );
  }
  const updated = upsertCodexToml(existing, entry.command, entry.args, true);
  return { path: filePath, content: updated, mode: 0o600 };
}

function normalizeRemoteHarness(raw) {
  const h = String(raw || '').trim().toLowerCase();
  if (h === 'claude' || h === 'claude-code') return 'claude';
  if (h === 'codex') return 'codex';
  if (h === 'gemini') return 'gemini';
  if (h === 'antigravity' || h === 'agy' || h === 't3-antigravity') return 'antigravity';
  throw new VaultError(`Unsupported remote harness '${raw}'. Choose claude, codex, gemini, or antigravity.`);
}

function connectSsh(rawTarget, {
  remoteRoot,
  mode = 'always',
  caller = null,
  identity = null,
  harnesses = null,
  remoteNode = DEFAULT_REMOTE_NODE,
  remoteIndex = DEFAULT_REMOTE_INDEX,
  shellRc = null,
  force = false,
  dryRun = false,
  homeDir = os.homedir(),
  spawnImpl = spawnSync,
} = {}) {
  const target = validateSshTarget(rawTarget);
  const normalizedMode = String(mode || 'always').toLowerCase();
  if (normalizedMode !== 'always' && normalizedMode !== 'prompt') {
    throw new VaultError(`Invalid --mode '${mode}'. Choose 'always' or 'prompt'.`);
  }
  if (!remoteRoot) {
    throw new VaultError('Specify the vault path on the remote host with `--remote-root /path/to/00system-vault`.');
  }
  if (normalizedMode === 'always' && shellRc !== null && shellRc !== undefined) {
    throw new VaultError('`--shell-rc` is only valid with `--mode prompt`.');
  }
  if (normalizedMode === 'prompt' && process.platform === 'win32') {
    throw new VaultError('`--mode prompt` needs a bash or zsh startup file and does not run on native Windows. Use `--mode always`.');
  }
  if (normalizedMode === 'prompt' && harnesses !== null && harnesses !== undefined) {
    throw new VaultError('`--harnesses` is only valid with `--mode always`.');
  }

  const validRemoteRoot = validateRemotePath(remoteRoot, '--remote-root');
  const validRemoteNode = validateRemotePath(remoteNode, '--remote-node');
  const validRemoteIndex = validateRemotePath(remoteIndex, '--remote-index');
  const identityPath = validateIdentityPath(identity);
  const resolvedHome = path.resolve(homeDir);

  const claudeCaller = validateCaller(caller, 'oracle');
  const codexCaller = validateCaller(caller, 'rowan');
  const geminiCaller = validateCaller(caller, 'nova');

  const claudeEntry = buildSshMcpEntry({
    target,
    remoteRoot: validRemoteRoot,
    caller: claudeCaller,
    identityPath,
    remoteNode: validRemoteNode,
    remoteIndex: validRemoteIndex,
  });
  const codexEntry = buildSshMcpEntry({
    target,
    remoteRoot: validRemoteRoot,
    caller: codexCaller,
    identityPath,
    remoteNode: validRemoteNode,
    remoteIndex: validRemoteIndex,
  });
  const geminiEntry = buildSshMcpEntry({
    target,
    remoteRoot: validRemoteRoot,
    caller: geminiCaller,
    identityPath,
    remoteNode: validRemoteNode,
    remoteIndex: validRemoteIndex,
  });

  // Preflight and stage ALL planned writes BEFORE probing or mutating disk.
  const staged = [];
  let rcPath = null;
  if (normalizedMode === 'prompt') {
    const cfgDir = path.join(resolvedHome, '.config', '00system');
    const mcpJsonPath = path.join(cfgDir, 'remote-mcp.json');
    const launcherPath = path.join(cfgDir, 'remote-launcher.sh');
    const defaultRc = process.platform === 'darwin' || (process.env.SHELL || '').endsWith('zsh')
      ? path.join(resolvedHome, '.zshrc')
      : path.join(resolvedHome, '.bashrc');
    rcPath = shellRc ? path.resolve(expandHome(shellRc)) : defaultRc;

    const rcBaseDir = isInsideDir(rcPath, resolvedHome) ? resolvedHome : null;
    assertNoSymlinkPath(mcpJsonPath, resolvedHome);
    assertNoSymlinkPath(launcherPath, resolvedHome);
    assertNoSymlinkPath(rcPath, rcBaseDir);

    const mcpJsonContent = JSON.stringify({ mcpServers: { memory: claudeEntry } }, null, 2) + '\n';
    const launcherContent = buildRemoteLauncherScript({ target, mcpJsonPath, codexEntry });
    const quotedLauncher = shellSingleQuote(launcherPath);
    const rcSnippet = `\n# 00system remote launcher (prompt to connect to ${target} or stay separate)\n[ -f ${quotedLauncher} ] && source ${quotedLauncher}\n`;

    staged.push({ path: mcpJsonPath, content: mcpJsonContent, mode: 0o600, baseDir: resolvedHome });
    staged.push({ path: launcherPath, content: launcherContent, mode: 0o644, baseDir: resolvedHome });

    const rcStat = lstatIfPresent(rcPath);
    if (rcStat && !rcStat.isFile()) {
      throw new VaultError(`Refusing to update non-regular shell rc file: ${rcPath}`);
    }
    const currentRc = rcStat ? fs.readFileSync(rcPath, 'utf8') : '';
    if (!currentRc.includes(quotedLauncher) && !currentRc.includes(launcherPath)) {
      staged.push({ path: rcPath, content: currentRc + rcSnippet, mode: 0o644, baseDir: rcBaseDir });
    } else {
      staged.push({ path: rcPath, unchanged: true });
    }
  } else {
    let requested;
    if (harnesses !== null && harnesses !== undefined) {
      const parts = String(harnesses).split(',').map(s => s.trim()).filter(Boolean);
      if (!parts.length) {
        throw new VaultError('`--harnesses` must name at least one harness (claude, codex, gemini, or antigravity).');
      }
      requested = parts.map(normalizeRemoteHarness);
    } else {
      const auto = [];
      if (lstatIfPresent(path.join(resolvedHome, '.claude.json')) || lstatIfPresent(path.join(resolvedHome, '.claude'))) auto.push('claude');
      if (lstatIfPresent(path.join(resolvedHome, '.codex'))) auto.push('codex');
      if (lstatIfPresent(path.join(resolvedHome, '.gemini'))) auto.push('gemini');
      if (lstatIfPresent(path.join(resolvedHome, '.gemini', 'antigravity'))) auto.push('antigravity');
      requested = auto.length ? auto : ['claude', 'codex'];
    }

    const deduped = [...new Set(requested)];
    for (const h of deduped) {
      if (h === 'claude') {
        staged.push({ ...stageJsonMcpUpdate(path.join(resolvedHome, '.claude.json'), claudeEntry, { force, baseDir: resolvedHome }), baseDir: resolvedHome });
      } else if (h === 'codex') {
        staged.push({ ...stageCodexTomlUpdate(path.join(resolvedHome, '.codex', 'config.toml'), codexEntry, { force, baseDir: resolvedHome }), baseDir: resolvedHome });
      } else if (h === 'gemini') {
        staged.push({ ...stageJsonMcpUpdate(path.join(resolvedHome, '.gemini', 'settings.json'), geminiEntry, { force, baseDir: resolvedHome }), baseDir: resolvedHome });
      } else if (h === 'antigravity') {
        staged.push({ ...stageJsonMcpUpdate(path.join(resolvedHome, '.gemini', 'antigravity', 'mcp_config.json'), geminiEntry, { force, baseDir: resolvedHome }), baseDir: resolvedHome });
      }
    }
  }

  let probe = null;
  if (!dryRun) {
    probe = probeSshMcp(claudeEntry, { spawnImpl });
  }

  const files = [];
  for (const item of staged) {
    if (item.unchanged) {
      files.push({ path: item.path, action: 'unchanged', backup: null });
    } else if (dryRun) {
      files.push({ path: item.path, action: 'would_write', backup: null });
    } else {
      const backup = atomicWrite(item.path, item.content, item.mode, item.baseDir);
      files.push({ path: item.path, action: 'written', backup });
    }
  }

  return {
    state: dryRun ? 'dry_run' : 'connected',
    mode: normalizedMode === 'prompt' ? 'ssh-prompt' : 'ssh-always',
    target,
    remote_root: validRemoteRoot,
    probe,
    files,
    ...(rcPath ? { next_step: `Run \`source ${shellSingleQuote(rcPath)}\` (or open a new terminal), then run \`claude\` or \`codex\`.` } : {}),
  };
}

function readGatewayReceiptIfPresent(receiptPath) {
  const resolved = receiptPath ? path.resolve(expandHome(receiptPath)) : DEFAULT_GATEWAY_RECEIPT;
  assertNoSymlinkPath(resolved);
  const stat = lstatIfPresent(resolved);
  if (!stat) return { path: resolved, receipt: null };
  if (!stat.isFile()) {
    throw new VaultError(`Gateway receipt is not a regular file: ${resolved}`);
  }
  try {
    return { path: resolved, receipt: JSON.parse(fs.readFileSync(resolved, 'utf8')) };
  } catch (err) {
    throw new VaultError(`Could not read gateway receipt ${resolved}: ${err.message}`);
  }
}

function assertSingleOwnerAllowPolicy(policies, expectedEmail, phase) {
  const ok = Array.isArray(policies)
    && policies.length === 1
    && policies[0].decision === 'allow'
    && Array.isArray(policies[0].include)
    && policies[0].include.length === 1
    && (!Array.isArray(policies[0].exclude) || policies[0].exclude.length === 0)
    && (!Array.isArray(policies[0].require) || policies[0].require.length === 0)
    && policies[0].include[0]?.email?.email?.toLowerCase() === expectedEmail;
  if (!ok) {
    throw new VaultError(
      `Cloudflare Access single-user allow policy check (${phase}) failed for ${expectedEmail}. Refusing to proceed.`,
    );
  }
}

async function connectWeb(rawClient, {
  host = null,
  accessTeam = null,
  email = null,
  redirectUri = null,
  receiptPath = null,
  tokenEnvPath = null,
  dryRun = false,
  fetchImpl = globalThis.fetch,
} = {}) {
  const client = String(rawClient || '').trim().toLowerCase();
  if (!['claude', 'chatgpt', 'gemini'].includes(client)) {
    throw new VaultError(`Unsupported web client '${rawClient}'. Choose claude, chatgpt, or gemini.`);
  }
  if (client !== 'gemini' && redirectUri) {
    throw new VaultError(`\`--redirect-uri\` is only used with \`00system zero connect web gemini\`.`);
  }

  const { path: resolvedReceiptPath, receipt } = readGatewayReceiptIfPresent(receiptPath);
  const resolvedHost = validateHostname(host || receipt?.hostname || '');
  const resolvedTeam = accessTeam || receipt?.team_domain || receipt?.access_team || null;
  const allowedEmail = (email || receipt?.allowed_email || '').trim().toLowerCase() || null;
  const mcpUrl = `https://${resolvedHost}/mcp`;

  if (client === 'claude' || client === 'chatgpt') {
    let gatewayCheck = null;
    if (!dryRun) {
      if (typeof fetchImpl !== 'function') {
        throw new VaultError('fetch is not available in this Node runtime.');
      }
      const mcpRes = await fetchImpl(mcpUrl, { method: 'GET' });
      const prmRes = await fetchImpl(`https://${resolvedHost}/.well-known/oauth-protected-resource`, { method: 'GET' });
      let prm = null;
      try { prm = await prmRes.json(); } catch { /* ignore */ }
      gatewayCheck = {
        mcp_status: mcpRes.status,
        prm_status: prmRes.status,
        authorization_servers: Array.isArray(prm?.authorization_servers) ? prm.authorization_servers : [],
      };
      if (mcpRes.status !== 401) {
        throw new VaultError(`Expected HTTP 401 (OAuth required) from ${mcpUrl}, got HTTP ${mcpRes.status}.`);
      }
    }

    const steps = client === 'claude'
      ? [
        'Open claude.ai -> Settings -> Connectors (or Integrations).',
        'Click Add custom connector.',
        `Enter Name "00system Memory" and MCP Server URL "${mcpUrl}".`,
        `Click Add, then Connect, and sign in with ${allowedEmail || 'your allowed Cloudflare Access email'}.`,
        'Once connected on web, it carries over automatically to Claude Desktop and Claude mobile.',
      ]
      : [
        'Open chatgpt.com -> Settings -> Apps & Connectors (enable Developer mode under Advanced settings if needed).',
        'Click Create / Add connector.',
        `Set Name "00system Memory", MCP Server URL "${mcpUrl}", and Authentication = OAuth.`,
        'Optional icon: must be at least 256x256 and at most 10 KB (use a 256px palette-quantized PNG).',
        `Click Create and complete Cloudflare Access sign-in with ${allowedEmail || 'your allowed email'}.`,
      ];

    return {
      state: dryRun ? 'dry_run' : 'ready',
      mode: 'web',
      client,
      mcp_url: mcpUrl,
      access_team: resolvedTeam,
      allowed_email: allowedEmail,
      gateway_check: gatewayCheck,
      ...(client === 'chatgpt' ? { icon_requirements: { min_px: 256, max_bytes: 10240 } } : {}),
      steps,
    };
  }

  // client === 'gemini'
  if (!redirectUri) {
    throw new VaultError(
      'Gemini Web requires `--redirect-uri <https-uri>`. In Gemini -> Connect to an MCP server -> Additional settings, click "Copy redirect URI" and pass it here.',
    );
  }
  const validRedirectUri = validateHttpsUri(redirectUri, { label: '--redirect-uri', rejectWildcard: true });

  if (!receipt || !receipt.account_id || !receipt.access_app_id) {
    throw new VaultError(`Gemini Web setup needs the gateway receipt with account_id and access_app_id (checked ${resolvedReceiptPath}). Pass \`--receipt <path>\`.`);
  }
  if (!allowedEmail) {
    throw new VaultError('Gemini Web setup requires an owner email in the gateway receipt (`allowed_email`) or via `--email <address>`.');
  }
  const teamDomain = validateHostname(resolvedTeam || '');
  const resolvedTokenEnv = tokenEnvPath ? path.resolve(expandHome(tokenEnvPath)) : DEFAULT_GATEWAY_TOKEN_ENV;

  if (dryRun) {
    return {
      state: 'dry_run',
      mode: 'web',
      client: 'gemini',
      mcp_url: mcpUrl,
      access_team: teamDomain,
      allowed_email: allowedEmail,
      redirect_uri: validRedirectUri,
      access_app_id: receipt.access_app_id,
      token_endpoint_auth_method: 'client_secret_post',
      steps: [
        `Would verify single-user allow policy for ${allowedEmail}, add ${validRedirectUri} to Cloudflare Access app ${receipt.access_app_id} allowed_uris, and re-verify policy.`,
        `Would register a client_secret_post OAuth client at https://${teamDomain}/cdn-cgi/access/oauth/registration.`,
      ],
    };
  }

  const token = readScopedTokenFromEnvFile(resolvedTokenEnv);
  const cf = createCloudflareClient({ token, fetchImpl });

  // Verify policy BEFORE mutating Access app.
  const prePolicies = await cf.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/policies`);
  assertSingleOwnerAllowPolicy(prePolicies, allowedEmail, 'pre-update');

  const currentApp = await cf.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}`);
  const dcr = currentApp?.oauth_configuration?.dynamic_client_registration;
  if (!dcr || !Array.isArray(dcr.allowed_uris)) {
    throw new VaultError('Cloudflare Access app does not have Managed OAuth dynamic_client_registration enabled.');
  }
  const alreadyAllowed = dcr.allowed_uris.includes(validRedirectUri);
  const nextUris = alreadyAllowed ? dcr.allowed_uris : [...dcr.allowed_uris, validRedirectUri];

  let resultingUris = nextUris;
  let accessAppUpdated = false;
  if (!alreadyAllowed) {
    const updatedApp = await cf.request('PUT', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}`, {
      ...currentApp,
      oauth_configuration: {
        ...currentApp.oauth_configuration,
        dynamic_client_registration: {
          ...dcr,
          allowed_uris: nextUris,
        },
      },
    });
    resultingUris = updatedApp?.oauth_configuration?.dynamic_client_registration?.allowed_uris;
    if (!Array.isArray(resultingUris) || !resultingUris.includes(validRedirectUri)) {
      throw new VaultError('Cloudflare Access PUT succeeded but did not retain the requested redirect URI in allowed_uris.');
    }
    accessAppUpdated = true;

    const postPolicies = await cf.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/policies`);
    assertSingleOwnerAllowPolicy(postPolicies, allowedEmail, 'post-update');
  }

  const partialNote = accessAppUpdated
    ? ' Note: Cloudflare Access allowed_uris was already updated and remains active.'
    : '';
  const regUrl = `https://${teamDomain}/cdn-cgi/access/oauth/registration`;
  let regRes;
  try {
    regRes = await fetchImpl(regUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      signal: typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(15_000)
        : undefined,
      body: JSON.stringify({
        client_name: 'Gemini 00system Memory',
        redirect_uris: [validRedirectUri],
        grant_types: ['authorization_code', 'refresh_token'],
        response_types: ['code'],
        token_endpoint_auth_method: 'client_secret_post',
      }),
    });
  } catch (err) {
    throw new VaultError(`Cloudflare OAuth client registration request failed: ${err.message}.${partialNote}`);
  }
  let regBody = null;
  try { regBody = await regRes.json(); } catch { /* ignore */ }
  if (!regRes.ok || !regBody?.client_id || !regBody?.client_secret) {
    throw new VaultError(`Cloudflare OAuth client registration failed (HTTP ${regRes.status}).${partialNote}`);
  }
  if (regBody.token_endpoint_auth_method !== 'client_secret_post') {
    throw new VaultError(
      `Cloudflare OAuth registration returned token_endpoint_auth_method '${regBody.token_endpoint_auth_method || 'missing'}' instead of 'client_secret_post'.${partialNote}`,
    );
  }
  if (!Array.isArray(regBody.redirect_uris) || !regBody.redirect_uris.includes(validRedirectUri)) {
    throw new VaultError(`Cloudflare OAuth registration response did not confirm redirect URI '${validRedirectUri}'.${partialNote}`);
  }

  return {
    state: 'ready',
    mode: 'web',
    client: 'gemini',
    mcp_url: mcpUrl,
    access_team: teamDomain,
    allowed_email: allowedEmail,
    redirect_uri: validRedirectUri,
    client_id: regBody.client_id,
    client_secret: regBody.client_secret,
    token_endpoint_auth_method: regBody.token_endpoint_auth_method,
    allowed_uris: resultingUris,
    access_app_updated: accessAppUpdated,
    policy_verified: true,
    steps: [
      `In Gemini -> Connect to an MCP server, keep MCP Server URL as "${mcpUrl}".`,
      `Paste Client ID: ${regBody.client_id}`,
      `Paste Client secret: ${regBody.client_secret}`,
      `Click Next and sign in with ${allowedEmail}.`,
    ],
  };
}

function formatConnectText(result) {
  const lines = [`00system zero connect (${result.mode}) — ${result.state}`];
  if (result.mcp_url) lines.push(`MCP URL: ${result.mcp_url}`);
  if (result.client_id) lines.push(`Client ID: ${result.client_id}`);
  if (result.client_secret) lines.push(`Client secret: ${result.client_secret}`);
  if (result.next_step) lines.push(`Next: ${result.next_step}`);
  if (Array.isArray(result.steps) && result.steps.length) {
    lines.push('');
    result.steps.forEach((step, idx) => lines.push(`${idx + 1}. ${step}`));
  }
  return lines.join('\n') + '\n';
}

module.exports = {
  shellSingleQuote,
  assertNoSymlinkPath,
  validateSshTarget,
  validateRemotePath,
  validateHttpsUri,
  buildSshMcpEntry,
  probeSshMcp,
  connectLocal,
  connectSsh,
  connectWeb,
  formatConnectText,
};
