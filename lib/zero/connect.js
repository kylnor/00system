'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const { VaultError, slug } = require('../vault/schema');
const { expandHome } = require('../config');
const {
  connectHarness,
  normalizeTarget,
  defaultHarnessPaths,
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

function atomicWrite(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  let backupPath = null;
  let effectiveMode = mode;
  if (fs.existsSync(filePath)) {
    const stat = fs.lstatSync(filePath);
    if (stat.isSymbolicLink()) {
      throw new VaultError(`Refusing to overwrite symlink: ${filePath}`);
    }
    effectiveMode = stat.mode & 0o777;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backupPath = `${filePath}.before-00system-${stamp}`;
    fs.copyFileSync(filePath, backupPath);
    try { fs.chmodSync(backupPath, effectiveMode); } catch { /* windows */ }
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
    fs.renameSync(staged, filePath);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return backupPath;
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

function validateHttpsUri(raw, label = 'redirect URI') {
  const value = String(raw || '').trim();
  if (!value || /\s/.test(value)) {
    throw new VaultError(`Invalid ${label}: must be a valid HTTPS URL.`);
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
  if (fs.existsSync(path.join(homeDir, '.claude.json')) || fs.existsSync(path.join(homeDir, '.claude'))) {
    found.push('claude');
  }
  if (fs.existsSync(path.join(homeDir, '.codex'))) {
    found.push('codex');
  }
  if (fs.existsSync(path.join(homeDir, '.gemini', 'antigravity'))) {
    found.push('antigravity');
  }
  return found;
}

function connectLocal(vaultRoot, {
  harnesses = null,
  caller = null,
  capture = false,
  dryRun = false,
  homeDir = os.homedir(),
} = {}) {
  const rawList = harnesses
    ? String(harnesses).split(',').map(s => s.trim()).filter(Boolean)
    : detectLocalHarnesses(homeDir);
  if (!rawList.length) {
    throw new VaultError('No local harnesses detected. Pass `--harnesses claude,codex,antigravity` explicitly.');
  }
  const results = [];
  for (const raw of rawList) {
    const target = normalizeTarget(raw);
    const res = connectHarness(vaultRoot, target, {
      caller: caller || undefined,
      capture: Boolean(capture),
      dryRun: Boolean(dryRun),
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
  const codexArgsToml = JSON.stringify(codexEntry.args);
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
  printf "Connect to 00system (${target}) or keep separate? [Y/n] "
  read -r reply
  case "$reply" in
    n|N|no|NO|separate|s|S) return 1 ;;
    *) return 0 ;;
  esac
}

claude() {
  if _00system_should_prompt "$@" && _00system_choose; then
    command claude --mcp-config "${mcpJsonPath}" "$@"
  else
    command claude "$@"
  fi
}

codex() {
  if _00system_should_prompt "$@" && _00system_choose; then
    command codex \\
      -c 'mcp_servers.memory.command="ssh"' \\
      -c 'mcp_servers.memory.args=${codexArgsToml}' \\
      "$@"
  else
    command codex "$@"
  fi
}
`;
}

function upsertJsonMcp(filePath, entry, dryRun) {
  let existing = {};
  if (fs.existsSync(filePath)) {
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
  const next = {
    ...existing,
    mcpServers: {
      ...(existing.mcpServers && typeof existing.mcpServers === 'object' ? existing.mcpServers : {}),
      memory: entry,
    },
  };
  const serialized = JSON.stringify(next, null, 2) + '\n';
  if (dryRun) {
    return { path: filePath, action: 'would_update', backup: null };
  }
  const backup = atomicWrite(filePath, serialized, 0o600);
  return { path: filePath, action: 'updated', backup };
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
  const validRemoteRoot = validateRemotePath(remoteRoot, '--remote-root');
  const validRemoteNode = validateRemotePath(remoteNode, '--remote-node');
  const validRemoteIndex = validateRemotePath(remoteIndex, '--remote-index');
  const identityPath = validateIdentityPath(identity);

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

  let probe = null;
  if (!dryRun) {
    probe = probeSshMcp(claudeEntry, { spawnImpl });
  }

  if (normalizedMode === 'prompt') {
    const cfgDir = path.join(homeDir, '.config', '00system');
    const mcpJsonPath = path.join(cfgDir, 'remote-mcp.json');
    const launcherPath = path.join(cfgDir, 'remote-launcher.sh');
    const defaultRc = process.platform === 'darwin' || (process.env.SHELL || '').endsWith('zsh')
      ? path.join(homeDir, '.zshrc')
      : path.join(homeDir, '.bashrc');
    const rcPath = shellRc ? path.resolve(expandHome(shellRc)) : defaultRc;
    const mcpJsonContent = JSON.stringify({ mcpServers: { memory: claudeEntry } }, null, 2) + '\n';
    const launcherContent = buildRemoteLauncherScript({ target, mcpJsonPath, codexEntry });
    const rcSnippet = `\n# 00system remote launcher (prompt to connect to ${target} or stay separate)\n[ -f "${launcherPath}" ] && source "${launcherPath}"\n`;

    const files = [];
    if (dryRun) {
      files.push({ path: mcpJsonPath, action: 'would_write' });
      files.push({ path: launcherPath, action: 'would_write' });
      files.push({ path: rcPath, action: 'would_source' });
    } else {
      fs.mkdirSync(cfgDir, { recursive: true, mode: 0o700 });
      files.push({ path: mcpJsonPath, action: 'written', backup: atomicWrite(mcpJsonPath, mcpJsonContent, 0o600) });
      files.push({ path: launcherPath, action: 'written', backup: atomicWrite(launcherPath, launcherContent, 0o644) });
      const currentRc = fs.existsSync(rcPath) ? fs.readFileSync(rcPath, 'utf8') : '';
      if (!currentRc.includes(launcherPath)) {
        files.push({ path: rcPath, action: 'updated', backup: atomicWrite(rcPath, currentRc + rcSnippet, 0o644) });
      } else {
        files.push({ path: rcPath, action: 'unchanged', backup: null });
      }
    }

    return {
      state: dryRun ? 'dry_run' : 'connected',
      mode: 'ssh-prompt',
      target,
      remote_root: validRemoteRoot,
      probe,
      files,
      next_step: `Run \`source ${rcPath}\` (or open a new terminal), then run \`claude\` or \`codex\`.`,
    };
  }

  // mode === 'always'
  const requested = harnesses
    ? String(harnesses).split(',').map(s => s.trim().toLowerCase()).filter(Boolean)
    : (() => {
      const auto = [];
      if (fs.existsSync(path.join(homeDir, '.claude.json')) || fs.existsSync(path.join(homeDir, '.claude'))) auto.push('claude');
      if (fs.existsSync(path.join(homeDir, '.codex'))) auto.push('codex');
      if (fs.existsSync(path.join(homeDir, '.gemini'))) auto.push('gemini');
      if (fs.existsSync(path.join(homeDir, '.gemini', 'antigravity'))) auto.push('antigravity');
      return auto.length ? auto : ['claude', 'codex'];
    })();

  const files = [];
  for (const h of requested) {
    if (h === 'claude' || h === 'claude-code') {
      files.push(upsertJsonMcp(path.join(homeDir, '.claude.json'), claudeEntry, dryRun));
    } else if (h === 'codex') {
      const tomlPath = path.join(homeDir, '.codex', 'config.toml');
      const existing = fs.existsSync(tomlPath) ? fs.readFileSync(tomlPath, 'utf8') : '';
      const updated = upsertCodexToml(existing, codexEntry.command, codexEntry.args, true);
      if (dryRun) {
        files.push({ path: tomlPath, action: 'would_update', backup: null });
      } else {
        files.push({ path: tomlPath, action: 'updated', backup: atomicWrite(tomlPath, updated, 0o600) });
      }
    } else if (h === 'gemini') {
      files.push(upsertJsonMcp(path.join(homeDir, '.gemini', 'settings.json'), geminiEntry, dryRun));
    } else if (h === 'antigravity' || h === 'agy') {
      files.push(upsertJsonMcp(path.join(homeDir, '.gemini', 'antigravity', 'mcp_config.json'), geminiEntry, dryRun));
    } else {
      throw new VaultError(`Unsupported remote harness '${h}'. Choose claude, codex, gemini, or antigravity.`);
    }
  }

  return {
    state: dryRun ? 'dry_run' : 'connected',
    mode: 'ssh-always',
    target,
    remote_root: validRemoteRoot,
    probe,
    files,
  };
}

function readGatewayReceiptIfPresent(receiptPath) {
  const resolved = receiptPath ? path.resolve(expandHome(receiptPath)) : DEFAULT_GATEWAY_RECEIPT;
  if (!fs.existsSync(resolved)) return { path: resolved, receipt: null };
  try {
    return { path: resolved, receipt: JSON.parse(fs.readFileSync(resolved, 'utf8')) };
  } catch (err) {
    throw new VaultError(`Could not read gateway receipt ${resolved}: ${err.message}`);
  }
}

async function connectWeb(rawClient, {
  host = null,
  accessTeam = null,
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

  const { path: resolvedReceiptPath, receipt } = readGatewayReceiptIfPresent(receiptPath);
  const resolvedHost = validateHostname(host || receipt?.hostname || '');
  const resolvedTeam = accessTeam || receipt?.access_team || null;
  const allowedEmail = receipt?.allowed_email || null;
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
  const validRedirectUri = validateHttpsUri(redirectUri, '--redirect-uri');

  if (!receipt || !receipt.account_id || !receipt.access_app_id) {
    throw new VaultError(`Gemini Web setup needs the gateway receipt with account_id and access_app_id (checked ${resolvedReceiptPath}). Pass \`--receipt <path>\`.`);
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
      redirect_uri: validRedirectUri,
      access_app_id: receipt.access_app_id,
      token_endpoint_auth_method: 'client_secret_post',
      steps: [
        `Would add ${validRedirectUri} to Cloudflare Access app ${receipt.access_app_id} allowed_uris and verify single-user allow policy.`,
        `Would register a client_secret_post OAuth client at https://${teamDomain}/cdn-cgi/access/oauth/registration.`,
      ],
    };
  }

  const token = readScopedTokenFromEnvFile(resolvedTokenEnv);
  const cf = createCloudflareClient({ token, fetchImpl });

  const currentApp = await cf.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}`);
  const dcr = currentApp?.oauth_configuration?.dynamic_client_registration;
  if (!dcr || !Array.isArray(dcr.allowed_uris)) {
    throw new VaultError('Cloudflare Access app does not have Managed OAuth dynamic_client_registration enabled.');
  }
  const nextUris = dcr.allowed_uris.includes(validRedirectUri)
    ? dcr.allowed_uris
    : [...dcr.allowed_uris, validRedirectUri];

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

  const policies = await cf.request('GET', `/accounts/${receipt.account_id}/access/apps/${receipt.access_app_id}/policies`);
  const expectedEmail = allowedEmail ? allowedEmail.toLowerCase() : null;
  const policyOk = Array.isArray(policies)
    && policies.length === 1
    && policies[0].decision === 'allow'
    && Array.isArray(policies[0].include)
    && policies[0].include.length === 1
    && (!expectedEmail || policies[0].include[0]?.email?.email?.toLowerCase() === expectedEmail);
  if (!policyOk) {
    throw new VaultError('Cloudflare Access single-user allow policy verification failed after updating allowed_uris.');
  }

  const regUrl = `https://${teamDomain}/cdn-cgi/access/oauth/registration`;
  const regRes = await fetchImpl(regUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      client_name: 'Gemini 00system Memory',
      redirect_uris: [validRedirectUri],
      grant_types: ['authorization_code', 'refresh_token'],
      response_types: ['code'],
      token_endpoint_auth_method: 'client_secret_post',
    }),
  });
  let regBody = null;
  try { regBody = await regRes.json(); } catch { /* ignore */ }
  if (!regRes.ok || !regBody?.client_id || !regBody?.client_secret) {
    throw new VaultError(`Cloudflare OAuth client registration failed (HTTP ${regRes.status}).`);
  }

  return {
    state: 'ready',
    mode: 'web',
    client: 'gemini',
    mcp_url: mcpUrl,
    access_team: teamDomain,
    redirect_uri: validRedirectUri,
    client_id: regBody.client_id,
    client_secret: regBody.client_secret,
    token_endpoint_auth_method: 'client_secret_post',
    allowed_uris: updatedApp?.oauth_configuration?.dynamic_client_registration?.allowed_uris || nextUris,
    policy_verified: true,
    steps: [
      `In Gemini -> Connect to an MCP server, keep MCP Server URL as "${mcpUrl}".`,
      `Paste Client ID: ${regBody.client_id}`,
      `Paste Client secret: ${regBody.client_secret}`,
      `Click Next and sign in with ${allowedEmail || 'your allowed Cloudflare Access email'}.`,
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
