'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const { initialize } = require('../lib/vault/files');
const {
  validateSshTarget,
  validateRemotePath,
  validateHttpsUri,
  connectLocal,
  connectSsh,
  connectWeb,
  formatConnectText,
} = require('../lib/zero/connect');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), prefix));
}

function mockSpawnOk() {
  return () => ({
    status: 0,
    stdout: JSON.stringify({
      jsonrpc: '2.0',
      id: 1,
      result: {
        protocolVersion: '2024-11-05',
        serverInfo: { name: '00system-memory', version: '0.2.1' },
      },
    }) + '\n',
    stderr: '',
  });
}

test('zero connect validators reject flag injection, wildcards, and unsafe inputs', () => {
  assert.equal(validateSshTarget('user@vault-host.local'), 'user@vault-host.local');
  assert.throws(() => validateSshTarget('-oProxyCommand=id'), /Invalid SSH target/);
  assert.throws(() => validateSshTarget('host;rm -rf /'), /Invalid SSH target/);
  assert.throws(() => validateSshTarget('host name'), /Invalid SSH target/);

  assert.equal(validateRemotePath('/home/alice/00system-vault', '--remote-root'), '/home/alice/00system-vault');
  assert.throws(() => validateRemotePath('relative/path', '--remote-root'), /Invalid --remote-root/);
  assert.throws(() => validateRemotePath('/home/alice;id', '--remote-root'), /Invalid --remote-root/);

  assert.equal(
    validateHttpsUri('https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123', { rejectWildcard: true }),
    'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123',
  );
  assert.throws(() => validateHttpsUri('https://example.com/*', { rejectWildcard: true }), /wildcards/);
  assert.throws(() => validateHttpsUri('http://example.com/cb'), /HTTPS/);
  assert.throws(() => validateHttpsUri('https://user:pass@example.com/cb'), /HTTPS/);
  assert.throws(() => validateHttpsUri('https://example.com/cb#frag'), /HTTPS/);
});

test('connectLocal wires a real vault and CLI local --dry-run succeeds', () => {
  const dir = tmpDir('00sys-local-connect-');
  try {
    const vaultRoot = path.join(dir, 'vault');
    initialize(vaultRoot, { synth: 'alpha', owner: 'alice', saveConfig: false });
    const claudeJson = path.join(dir, '.claude.json');
    const claudeSettings = path.join(dir, '.claude', 'settings.json');

    const res = connectLocal(vaultRoot, {
      harnesses: 'claude',
      caller: 'alpha',
      pathsByHarness: { claude: { configPath: claudeJson, hooksPath: claudeSettings } },
    });
    assert.equal(res.state, 'connected');
    assert.equal(res.mode, 'local');
    assert.equal(res.harnesses.length, 1);
    const written = JSON.parse(fs.readFileSync(claudeJson, 'utf8'));
    assert.ok(written.mcpServers.memory.args.includes(vaultRoot));

    const cliRes = spawnSync(process.execPath, [
      INDEX_JS, 'zero', 'connect', 'local',
      '--root', vaultRoot,
      '--harnesses', 'claude',
      '--dry-run',
    ], { encoding: 'utf8', env: { ...process.env, HOME: dir, USERPROFILE: dir } });
    assert.equal(cliRes.status, 0, cliRes.stderr);
    const parsed = JSON.parse(cliRes.stdout);
    assert.equal(parsed.state, 'dry_run');
    assert.equal(parsed.mode, 'local');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('connectSsh (always mode) verifies MCP probe, writes configs, and protects unrelated memory entries', () => {
  const home = tmpDir('00sys-ssh-always-');
  try {
    fs.writeFileSync(path.join(home, '.claude.json'), JSON.stringify({ mcpServers: { existing: { command: 'true' } } }));
    fs.mkdirSync(path.join(home, '.codex'), { recursive: true });
    fs.writeFileSync(path.join(home, '.codex', 'config.toml'), 'model = "gpt-5"\n');
    fs.mkdirSync(path.join(home, '.gemini', 'antigravity'), { recursive: true });

    const res = connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    });

    assert.equal(res.state, 'connected');
    assert.equal(res.mode, 'ssh-always');
    assert.equal(res.probe.server_name, '00system-memory');

    const claudeCfg = JSON.parse(fs.readFileSync(path.join(home, '.claude.json'), 'utf8'));
    assert.equal(claudeCfg.mcpServers.existing.command, 'true');
    assert.equal(claudeCfg.mcpServers.memory.command, 'ssh');
    assert.ok(claudeCfg.mcpServers.memory.args.includes('alice@vaultbox'));
    assert.ok(claudeCfg.mcpServers.memory.args.includes('oracle'));

    const codexToml = fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8');
    assert.match(codexToml, /\[mcp_servers\.memory\]/);
    assert.match(codexToml, /"alice@vaultbox"/);

    // Re-running on existing 00system SSH config succeeds without --force
    const res2 = connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    });
    assert.equal(res2.state, 'connected');

    // Unrelated memory server in .claude.json is rejected unless --force
    fs.writeFileSync(path.join(home, '.claude.json'), JSON.stringify({
      mcpServers: { memory: { command: 'custom-memory-server', args: [] } },
    }));
    assert.throws(() => connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      harnesses: 'claude',
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    }), /does not belong to 00system/);

    // Invalid harness in list fails preflight BEFORE probing or writing anything
    let probed = false;
    assert.throws(() => connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      harnesses: 'codex,bogus',
      homeDir: home,
      spawnImpl: () => { probed = true; return mockSpawnOk()(); },
    }), /Unsupported remote harness/);
    // Empty harnesses list throws before probing
    assert.throws(() => connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      harnesses: ' , ',
      homeDir: home,
      spawnImpl: () => { probed = true; return mockSpawnOk()(); },
    }), /at least one harness/);
    assert.equal(probed, false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('connectSsh rejects symlinks (dangling and parent) before reading or writing', () => {
  const home = tmpDir('00sys-ssh-symlink-');
  try {
    // Dangling symlink at ~/.claude.json
    fs.symlinkSync(path.join(home, 'nonexistent-target.json'), path.join(home, '.claude.json'));
    assert.throws(() => connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      harnesses: 'claude',
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    }), /symlink/);

    // Symlinked parent directory for ~/.gemini
    const outside = tmpDir('00sys-outside-');
    try {
      fs.symlinkSync(outside, path.join(home, '.gemini'));
      assert.throws(() => connectSsh('alice@vaultbox', {
        remoteRoot: '/home/alice/00system-vault',
        mode: 'always',
        harnesses: 'gemini',
        homeDir: home,
        spawnImpl: mockSpawnOk(),
      }), /symlink/);
    } finally {
      fs.rmSync(outside, { recursive: true, force: true });
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('connectSsh fails closed when SSH MCP probe fails', () => {
  const home = tmpDir('00sys-ssh-fail-');
  try {
    assert.throws(() => connectSsh('alice@vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'always',
      homeDir: home,
      spawnImpl: () => ({ status: 255, stdout: '', stderr: 'Permission denied' }),
    }), /SSH MCP probe/);
    assert.equal(fs.existsSync(path.join(home, '.claude.json')), false);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('connectSsh (prompt mode) is refused on native Windows', {
  skip: process.platform !== 'win32' && 'Windows only',
}, () => {
  assert.throws(() => connectSsh('alice@vaultbox', {
    remoteRoot: '/home/alice/00system-vault',
    mode: 'prompt',
    spawnImpl: () => assert.fail('must refuse before contacting the host'),
  }), /does not run on native Windows/);
});

test('connectSsh (prompt mode) safely shell-quotes special characters in HOME and executes cleanly', {
  skip: process.platform === 'win32' && 'prompt mode writes a bash or zsh startup file',
}, () => {
  const base = tmpDir('00sys-ssh-prompt-');
  const home = path.join(base, "my 'home' $UNEXPANDED dir");
  fs.mkdirSync(home, { recursive: true });
  try {
    const rcPath = path.join(home, '.bashrc');
    fs.writeFileSync(rcPath, '# existing rc\n');

    const res1 = connectSsh('vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'prompt',
      shellRc: rcPath,
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    });
    assert.equal(res1.state, 'connected');
    assert.equal(res1.mode, 'ssh-prompt');

    const launcherPath = path.join(home, '.config', '00system', 'remote-launcher.sh');
    const mcpPath = path.join(home, '.config', '00system', 'remote-mcp.json');
    assert.equal(fs.existsSync(launcherPath), true);
    assert.equal(fs.existsSync(mcpPath), true);

    // Execute the generated rc + launcher under bash with a stub claude binary
    const stubBin = path.join(base, 'bin');
    fs.mkdirSync(stubBin, { recursive: true });
    const stubClaude = path.join(stubBin, 'claude');
    fs.writeFileSync(stubClaude, '#!/usr/bin/env bash\nprintf "%s\\n" "$@"\n', { mode: 0o755 });

    // Source rcPath and invoke _00system_should_prompt override + claude with OOSYSTEM_CONNECT=1
    const runRes = spawnSync('bash', ['-c', `
      set -e
      export UNEXPANDED="SHOULD_NOT_EXPAND"
      export PATH="${stubBin}:$PATH"
      source "$1"
      _00system_should_prompt() { return 0; }
      OOSYSTEM_CONNECT=1 claude --test-arg
    `, '--', rcPath], { encoding: 'utf8' });
    assert.equal(runRes.status, 0, runRes.stderr);
    const lines = runRes.stdout.trim().split('\n');
    assert.deepEqual(lines, ['--mcp-config', mcpPath, '--test-arg']);

    // Idempotent second run does not duplicate the rc line
    const res2 = connectSsh('vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'prompt',
      shellRc: rcPath,
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    });
    const rcFileEntry = res2.files.find(f => f.path === rcPath);
    assert.equal(rcFileEntry.action, 'unchanged');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('connectWeb claude and chatgpt verify 401 gateway and return instructions', async () => {
  const fetchMock = async (url) => {
    if (url.endsWith('/mcp')) {
      return { status: 401, ok: false, async json() { return {}; } };
    }
    if (url.endsWith('/.well-known/oauth-protected-resource')) {
      return {
        status: 200,
        ok: true,
        async json() { return { authorization_servers: ['https://team.cloudflareaccess.com'] }; },
      };
    }
    throw new Error(`Unexpected URL: ${url}`);
  };

  const claudeRes = await connectWeb('claude', {
    host: 'memory.example.com',
    receiptPath: '/nonexistent/receipt.json',
    fetchImpl: fetchMock,
  });
  assert.equal(claudeRes.state, 'ready');
  assert.equal(claudeRes.mcp_url, 'https://memory.example.com/mcp');
  assert.equal(claudeRes.gateway_check.mcp_status, 401);

  const chatgptRes = await connectWeb('chatgpt', {
    host: 'memory.example.com',
    receiptPath: '/nonexistent/receipt.json',
    fetchImpl: fetchMock,
  });
  assert.equal(chatgptRes.state, 'ready');
  assert.deepEqual(chatgptRes.icon_requirements, { min_px: 256, max_bytes: 10240 });
  assert.match(formatConnectText(chatgptRes), /256x256/);
});

test('connectWeb gemini verifies policy before & after PUT, uses team_domain, and validates DCR response', async () => {
  const dir = tmpDir('00sys-web-gemini-');
  try {
    const receiptPath = path.join(dir, 'cloudflare.json');
    const tokenEnvPath = path.join(dir, 'cloudflare.env');
    fs.writeFileSync(receiptPath, JSON.stringify({
      hostname: 'memory.example.com',
      account_id: 'acct-1',
      access_app_id: 'app-1',
      team_domain: 'team.cloudflareaccess.com',
      allowed_email: 'owner@example.com',
    }));
    fs.writeFileSync(tokenEnvPath, 'CLOUDFLARE_API_TOKEN=test-cf-token\n', { mode: 0o600 });

    const geminiUri = 'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test123';
    const seen = [];

    const makeFetchMock = ({ policyEmail = 'owner@example.com', regAuthMethod = 'client_secret_post', regStatus = 201 } = {}) => async (url, opts = {}) => {
      const method = opts.method || 'GET';
      const body = opts.body ? JSON.parse(opts.body) : null;
      seen.push({ method, url, body });

      if (method === 'GET' && url.endsWith('/access/apps/app-1/policies')) {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              success: true,
              result: policyEmail
                ? [{ decision: 'allow', include: [{ email: { email: policyEmail } }] }]
                : [{ decision: 'allow', include: [{ everyone: {} }] }],
            });
          },
        };
      }
      if (method === 'GET' && url.endsWith('/access/apps/app-1')) {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              success: true,
              result: {
                id: 'app-1',
                name: '00system',
                oauth_configuration: {
                  enabled: true,
                  dynamic_client_registration: {
                    enabled: true,
                    allowed_uris: ['https://claude.ai/api/mcp/auth_callback'],
                  },
                },
              },
            });
          },
        };
      }
      if (method === 'PUT' && url.endsWith('/access/apps/app-1')) {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({ success: true, result: body });
          },
        };
      }
      if (method === 'POST' && url === 'https://team.cloudflareaccess.com/cdn-cgi/access/oauth/registration') {
        assert.equal(body.token_endpoint_auth_method, 'client_secret_post');
        assert.deepEqual(body.redirect_uris, [geminiUri]);
        return {
          ok: regStatus >= 200 && regStatus < 300,
          status: regStatus,
          async json() {
            return regStatus === 201
              ? {
                client_id: 'cid-123',
                client_secret: 'csec-456',
                token_endpoint_auth_method: regAuthMethod,
                redirect_uris: [geminiUri],
              }
              : { error: 'bad_request' };
          },
        };
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    };

    // Happy path
    const res = await connectWeb('gemini', {
      redirectUri: geminiUri,
      receiptPath,
      tokenEnvPath,
      fetchImpl: makeFetchMock(),
    });
    assert.equal(res.state, 'ready');
    assert.equal(res.client_id, 'cid-123');
    assert.equal(res.client_secret, 'csec-456');
    assert.equal(res.token_endpoint_auth_method, 'client_secret_post');
    assert.equal(res.policy_verified, true);
    assert.equal(seen[0].url.endsWith('/policies'), true, 'must verify policies BEFORE PUT');
    assert.equal(seen.length, 5);

    // Rejects Everyone policy BEFORE making any PUT
    seen.length = 0;
    await assert.rejects(() => connectWeb('gemini', {
      redirectUri: geminiUri,
      receiptPath,
      tokenEnvPath,
      fetchImpl: makeFetchMock({ policyEmail: null }),
    }), /pre-update/);
    assert.equal(seen.some(s => s.method === 'PUT'), false);

    // Rejects mismatched token_endpoint_auth_method and notes partial update
    await assert.rejects(() => connectWeb('gemini', {
      redirectUri: geminiUri,
      receiptPath,
      tokenEnvPath,
      fetchImpl: makeFetchMock({ regAuthMethod: 'client_secret_basic' }),
    }), /client_secret_basic.*allowed_uris was already updated/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('zero connect CLI rejects missing flag value before --dry-run and validates modes', () => {
  const missingVal = spawnSync(process.execPath, [
    INDEX_JS, 'zero', 'connect', 'ssh', 'alice@vaultbox',
    '--remote-root', '/home/alice/00system-vault',
    '--shell-rc', '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(missingVal.status, 0);
  assert.match(missingVal.stderr, /Missing value for --shell-rc/);

  const emptyHarnesses = spawnSync(process.execPath, [
    INDEX_JS, 'zero', 'connect', 'ssh', 'alice@vaultbox',
    '--remote-root', '/home/alice/00system-vault',
    '--harnesses', '',
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(emptyHarnesses.status, 0);
  assert.match(emptyHarnesses.stderr, /at least one harness/);

  const promptWithEmptyHarnesses = spawnSync(process.execPath, [
    INDEX_JS, 'zero', 'connect', 'ssh', 'alice@vaultbox',
    '--remote-root', '/home/alice/00system-vault',
    '--mode', 'prompt',
    '--harnesses', '',
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.notEqual(promptWithEmptyHarnesses.status, 0);
  if (process.platform === 'win32') {
    assert.match(promptWithEmptyHarnesses.stderr, /does not run on native Windows/);
    return;
  }
  assert.match(promptWithEmptyHarnesses.stderr, /only valid with `--mode always`/);

  const okDryRun = spawnSync(process.execPath, [
    INDEX_JS, 'zero', 'connect', 'ssh', 'alice@vaultbox',
    '--remote-root', '/home/alice/00system-vault',
    '--mode', 'prompt',
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(okDryRun.status, 0, okDryRun.stderr);
  const parsed = JSON.parse(okDryRun.stdout);
  assert.equal(parsed.state, 'dry_run');
  assert.equal(parsed.mode, 'ssh-prompt');
});
