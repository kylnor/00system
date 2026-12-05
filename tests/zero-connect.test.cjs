'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  validateSshTarget,
  validateRemotePath,
  validateHttpsUri,
  connectSsh,
  connectWeb,
  formatConnectText,
} = require('../lib/zero/connect');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');

function tmpDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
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

test('zero connect validators reject flag injection and unsafe inputs', () => {
  assert.equal(validateSshTarget('user@vault-host.local'), 'user@vault-host.local');
  assert.throws(() => validateSshTarget('-oProxyCommand=id'), /Invalid SSH target/);
  assert.throws(() => validateSshTarget('host;rm -rf /'), /Invalid SSH target/);
  assert.throws(() => validateSshTarget('host name'), /Invalid SSH target/);

  assert.equal(validateRemotePath('/home/alice/00system-vault', '--remote-root'), '/home/alice/00system-vault');
  assert.throws(() => validateRemotePath('relative/path', '--remote-root'), /Invalid --remote-root/);
  assert.throws(() => validateRemotePath('/home/alice;id', '--remote-root'), /Invalid --remote-root/);

  assert.equal(
    validateHttpsUri('https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123'),
    'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-abc123',
  );
  assert.throws(() => validateHttpsUri('http://example.com/cb'), /HTTPS/);
  assert.throws(() => validateHttpsUri('https://user:pass@example.com/cb'), /HTTPS/);
  assert.throws(() => validateHttpsUri('https://example.com/cb#frag'), /HTTPS/);
});

test('connectSsh (always mode) verifies MCP probe and writes harness configs', () => {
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

    const geminiCfg = JSON.parse(fs.readFileSync(path.join(home, '.gemini', 'settings.json'), 'utf8'));
    assert.equal(geminiCfg.mcpServers.memory.command, 'ssh');
    assert.ok(geminiCfg.mcpServers.memory.args.includes('nova'));

    const agyCfg = JSON.parse(fs.readFileSync(path.join(home, '.gemini', 'antigravity', 'mcp_config.json'), 'utf8'));
    assert.equal(agyCfg.mcpServers.memory.command, 'ssh');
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

test('connectSsh (prompt mode) installs interactive launcher and sources shell rc idempotently', () => {
  const home = tmpDir('00sys-ssh-prompt-');
  try {
    const rcPath = path.join(home, '.zshrc');
    fs.writeFileSync(rcPath, 'export PATH="$HOME/.local/bin:$PATH"\n');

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

    const syntax = spawnSync('bash', ['-n', launcherPath], { encoding: 'utf8' });
    assert.equal(syntax.status, 0, syntax.stderr);

    // Second run should not duplicate the rc source line
    const res2 = connectSsh('vaultbox', {
      remoteRoot: '/home/alice/00system-vault',
      mode: 'prompt',
      shellRc: rcPath,
      homeDir: home,
      spawnImpl: mockSpawnOk(),
    });
    const rcFileEntry = res2.files.find(f => f.path === rcPath);
    assert.equal(rcFileEntry.action, 'unchanged');
    const rcText = fs.readFileSync(rcPath, 'utf8');
    assert.equal(rcText.split(launcherPath).length - 1, 2); // once in [ -f ... ], once in source ...
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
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

test('connectWeb gemini updates Cloudflare Access allowed_uris and registers client_secret_post', async () => {
  const dir = tmpDir('00sys-web-gemini-');
  try {
    const receiptPath = path.join(dir, 'cloudflare.json');
    const tokenEnvPath = path.join(dir, 'cloudflare.env');
    fs.writeFileSync(receiptPath, JSON.stringify({
      hostname: 'memory.example.com',
      account_id: 'acct-1',
      access_app_id: 'app-1',
      access_team: 'team.cloudflareaccess.com',
      allowed_email: 'owner@example.com',
    }));
    fs.writeFileSync(tokenEnvPath, 'CLOUDFLARE_API_TOKEN=test-cf-token\n', { mode: 0o600 });

    const geminiUri = 'https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test123';
    const seen = [];

    const fetchMock = async (url, opts = {}) => {
      const method = opts.method || 'GET';
      const body = opts.body ? JSON.parse(opts.body) : null;
      seen.push({ method, url, body });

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
      if (method === 'GET' && url.endsWith('/access/apps/app-1/policies')) {
        return {
          ok: true,
          status: 200,
          async text() {
            return JSON.stringify({
              success: true,
              result: [{ decision: 'allow', include: [{ email: { email: 'owner@example.com' } }] }],
            });
          },
        };
      }
      if (method === 'POST' && url === 'https://team.cloudflareaccess.com/cdn-cgi/access/oauth/registration') {
        assert.equal(body.token_endpoint_auth_method, 'client_secret_post');
        assert.deepEqual(body.redirect_uris, [geminiUri]);
        return {
          ok: true,
          status: 201,
          async json() {
            return { client_id: 'cid-123', client_secret: 'csec-456' };
          },
        };
      }
      throw new Error(`Unexpected fetch: ${method} ${url}`);
    };

    const res = await connectWeb('gemini', {
      redirectUri: geminiUri,
      receiptPath,
      tokenEnvPath,
      fetchImpl: fetchMock,
    });

    assert.equal(res.state, 'ready');
    assert.equal(res.client_id, 'cid-123');
    assert.equal(res.client_secret, 'csec-456');
    assert.equal(res.token_endpoint_auth_method, 'client_secret_post');
    assert.equal(res.policy_verified, true);
    assert.deepEqual(res.allowed_uris, [
      'https://claude.ai/api/mcp/auth_callback',
      geminiUri,
    ]);
    assert.equal(seen.length, 4);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('zero connect CLI --dry-run works end-to-end', () => {
  const res = spawnSync(process.execPath, [
    INDEX_JS, 'zero', 'connect', 'ssh', 'alice@vaultbox',
    '--remote-root', '/home/alice/00system-vault',
    '--mode', 'prompt',
    '--dry-run',
  ], { encoding: 'utf8' });
  assert.equal(res.status, 0, res.stderr);
  const parsed = JSON.parse(res.stdout);
  assert.equal(parsed.state, 'dry_run');
  assert.equal(parsed.mode, 'ssh-prompt');
});
