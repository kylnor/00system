'use strict';

// Installs the packed package on a disposable Windows machine and uses it the way Claude Code,
// Codex and Task Scheduler do. It registers a real scheduled task, so it runs only in CI.

const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

assert.equal(process.platform, 'win32', 'Windows only');
assert.ok(process.env.CI, 'Runs only in CI');

const REPO = path.resolve(__dirname, '..');
const base = fs.mkdtempSync(path.join(os.tmpdir(), '00system-install-'));
const home = path.join(base, "Ann O'Neil");
const prefix = path.join(home, 'AppData', 'Roaming', 'npm');
// Same layout as the Node.js installer: a folder with a space, reached through PATH.
const nodeDir = path.join(base, 'Program Files', 'nodejs');
const node = path.join(nodeDir, 'node.exe');
for (const dir of [prefix, nodeDir, path.join(home, '.claude'), path.join(home, '.codex')]) fs.mkdirSync(dir, { recursive: true });
fs.copyFileSync(process.execPath, node);

const env = { ...process.env, USERPROFILE: home, HOME: home, APPDATA: path.join(home, 'AppData', 'Roaming') };
const pathKey = Object.keys(env).find(key => key.toUpperCase() === 'PATH');
env[pathKey] = [nodeDir, prefix, env[pathKey]].join(path.delimiter);
delete env.ZEROSYSTEM_CONFIG;

const ps51 = path.join(process.env.SystemRoot, 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
const step = text => console.log(`\n== ${text}`);

function run(command, args, options = {}) {
  const result = spawnSync(command, args, { encoding: 'utf8', env, cwd: home, timeout: 120_000, ...options });
  if (result.error) throw result.error;
  return result;
}

function ok(result, label) {
  assert.equal(result.status, 0, `${label}\nstdout: ${result.stdout}\nstderr: ${result.stderr}`);
  return result.stdout;
}

const installed = path.join(prefix, 'node_modules', '00system', 'index.js');
const cli = (...args) => run(node, ['--no-warnings=ExperimentalWarning', installed, ...args]);
const json = (...args) => JSON.parse(ok(cli(...args), args.join(' ')).trim().split('\n').at(-1));

try {
  step('npm pack and global install');
  const packed = JSON.parse(ok(spawnSync('npm', ['pack', '--json', '--pack-destination', `"${base}"`], {
    cwd: REPO, encoding: 'utf8', shell: true,
  }), 'npm pack'));
  const tarball = path.join(base, packed[0].filename);
  ok(run('npm', ['install', '-g', '--prefix', `"${prefix}"`, `"${tarball}"`], { shell: true }), 'npm install');
  const version = require('../package.json').version;
  for (const [shell, args] of [[ps51, ['-NoProfile', '-Command', '00system.cmd --version']], ['cmd.exe', ['/d', '/c', '00system --version']]]) {
    assert.ok(ok(run(shell, args), shell).includes(version));
  }

  step('guided setup: both tools, capture, daily rounds');
  const setup = json('setup', '--yes', '--json', '--owner', 'ann', '--synth', 'assistant',
    '--connect', 'claude,codex', '--capture', '--schedule', '--time', '08:00');
  assert.equal(setup.state, 'completed', JSON.stringify(setup, null, 2));
  assert.equal(setup.schedule.state, 'scheduled');
  const root = setup.root;
  assert.ok(root.startsWith(home), root);

  step('Claude Code runs its hooks without a shell');
  const claudeHooks = JSON.parse(fs.readFileSync(path.join(home, '.claude', 'settings.json'), 'utf8')).hooks;
  const turn = (id, word) => [
    ['UserPromptSubmit', { hook_event_name: 'UserPromptSubmit', session_id: id, turn_id: `${id}-1`, prompt: `Please explain how the ${word} assignment should be organised.` }],
    ['Stop', { hook_event_name: 'Stop', session_id: id, turn_id: `${id}-1`, last_assistant_message: `Start the ${word} assignment with an outline, then draft each section.` }],
  ];
  const silent = (result, label) => assert.deepEqual([result.status, result.stdout, result.stderr], [0, '', ''], label);
  for (const [event, payload] of turn('claude-session', 'heliotrope')) {
    const hook = claudeHooks[event][0].hooks[0];
    silent(run(hook.command, hook.args, { input: JSON.stringify(payload) }), `claude ${event}`);
  }

  step('Codex runs its hooks through PowerShell or cmd.exe');
  const codexHooks = JSON.parse(fs.readFileSync(path.join(home, '.codex', 'hooks.json'), 'utf8')).hooks;
  const suffix = '\nif ($?) { exit 0 }\nif ($LASTEXITCODE) { exit $LASTEXITCODE }\nexit 1';
  const shells = {
    powershell: command => [ps51, ['-NoProfile', '-Command', command + suffix]],
    pwsh: command => ['pwsh.exe', ['-NoProfile', '-Command', command + suffix]],
    cmd: command => [process.env.ComSpec, ['/C', `"${command}"`], { windowsVerbatimArguments: true }],
  };
  const words = { powershell: 'marigold', pwsh: 'periwinkle', cmd: 'snapdragon' };
  for (const [name, build] of Object.entries(shells)) {
    for (const [event, payload] of turn(`codex-${name}`, words[name])) {
      const { command } = codexHooks[event][0].hooks[0];
      assert.match(command, /^node /);
      const [program, args, extra] = build(command);
      silent(run(program, args, { input: JSON.stringify(payload), ...extra }), `codex ${name} ${event}`);
    }
  }

  step('the configured MCP server recalls every captured turn');
  const server = JSON.parse(fs.readFileSync(path.join(home, '.claude.json'), 'utf8')).mcpServers.memory;
  const TOML = require('smol-toml');
  const codexServer = TOML.parse(fs.readFileSync(path.join(home, '.codex', 'config.toml'), 'utf8')).mcp_servers.memory;
  for (const { command, args } of [server, codexServer]) {
    const queries = ['heliotrope', ...Object.values(words)];
    const messages = [
      { id: 1, method: 'initialize', params: { protocolVersion: '2025-06-18', capabilities: {}, clientInfo: { name: 'smoke', version: '1' } } },
      { method: 'notifications/initialized' },
      ...queries.map((query, i) => ({ id: i + 2, method: 'tools/call', params: { name: 'recall_search', arguments: { query } } })),
    ].map(m => JSON.stringify({ jsonrpc: '2.0', ...m })).join('\n') + '\n';
    const replies = ok(run(command, args, { input: messages }), 'mcp stdio').trim().split('\n').map(line => JSON.parse(line));
    queries.forEach((query, i) => {
      const text = JSON.stringify(replies.find(r => r.id === i + 2)?.result);
      assert.match(text, /matched/, query);
      assert.ok(text.includes(`Start the ${query} assignment`) || text.includes(`the ${query} assignment`), text);
    });
  }

  step('daily rounds: the registered task really runs');
  assert.equal(cli('zero', 'rounds').status, 0);
  assert.equal(json('zero', 'schedule', 'status').state, 'scheduled');
  const schtasks = (...args) => run(path.join(process.env.SystemRoot, 'System32', 'schtasks.exe'), args);
  const details = ok(schtasks('/Query', '/TN', '00system-zero-rounds', '/V', '/FO', 'LIST'), 'task details');
  console.log(details.split(/\r?\n/).filter(l => /Run As User|Logon Mode|Next Run|Task To Run/.test(l)).join('\n'));
  assert.ok(details.includes(os.userInfo().username), 'the task runs as the installing user');
  const baseline = path.join(root, '.00system', 'rounds-baseline.json');
  const before = fs.statSync(baseline).mtimeMs;
  ok(schtasks('/Run', '/TN', '00system-zero-rounds'), 'start task');
  const deadline = Date.now() + 30_000;
  while (fs.statSync(baseline).mtimeMs === before && Date.now() < deadline) {
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 500);
  }
  console.log(ok(schtasks('/Query', '/TN', '00system-zero-rounds', '/V', '/FO', 'LIST'), 'task result')
    .split(/\r?\n/).filter(l => /Last R|Status/.test(l)).join('\n'));
  assert.notEqual(fs.statSync(baseline).mtimeMs, before, 'the scheduled task updated the rounds baseline');

  step('a second vault leaves the first daily task alone');
  const second = path.join(home, "Zo\u00eb's vault");
  json('init', '--root', second, '--synth', 'assistant', '--owner', 'ann', '--no-save-config');
  const other = json('zero', 'schedule', 'status', '--root', second);
  assert.deepEqual([other.state, other.configured_root], ['unscheduled', root]);
  assert.notEqual(cli('zero', 'schedule', 'on', '--root', second).status, 0);
  json('zero', 'schedule', 'off', '--root', second);
  assert.equal(json('zero', 'schedule', 'status').state, 'scheduled');

  step('desktop notification script');
  const { WINDOWS_NOTIFICATION } = require('../lib/zero/rounds');
  ok(run(ps51, ['-NoProfile', '-NonInteractive', '-STA', '-Command', WINDOWS_NOTIFICATION], {
    env: { ...env, ZERO_NOTIFICATION: "Rounds found 1 problem in Ann's $vault" },
  }), 'notification');

  step('status, backup and restore');
  assert.equal(json('memory', 'health').state, 'ready');
  ok(cli('status'), 'status');
  const snapshot = path.join(home, 'Backups', 'snapshot 1');
  assert.equal(json('memory', 'backup', '--out', snapshot).state, 'backed_up');
  const restored = path.join(home, 'restored vault');
  assert.equal(json('memory', 'restore', '--from', snapshot, '--root', restored).state, 'restored');
  assert.equal(json('memory', 'health', '--root', restored).state, 'ready');

  step('the printed handoff command works when pasted into PowerShell and cmd.exe');
  for (const [shell, args, extra] of [
    [ps51, ['-NoProfile', '-Command', setup.orient_command]],
    ['cmd.exe', ['/d', '/s', '/c', `"${setup.orient_command}"`], { windowsVerbatimArguments: true }],
  ]) assert.match(ok(run(shell, args, extra), setup.orient_command), /"synth":"zero"/);

  step('disconnect and unschedule');
  for (const target of ['claude', 'codex']) assert.equal(json('memory', 'disconnect', target).state, 'disconnected');
  const left = [path.join(home, '.claude', 'settings.json'), path.join(home, '.codex', 'hooks.json')]
    .map(file => fs.readFileSync(file, 'utf8')).join('');
  assert.doesNotMatch(left, /00system/);
  assert.equal(json('zero', 'schedule', 'off').state, 'unscheduled');
  assert.equal(json('zero', 'schedule', 'status').state, 'unscheduled');
  assert.equal(json('zero', 'schedule', 'on', '--root', second).state, 'scheduled');
  assert.equal(json('zero', 'schedule', 'status', '--root', second).state, 'scheduled');
  assert.equal(json('zero', 'schedule', 'off', '--root', second).state, 'unscheduled');
  console.log('\nWindows install: all steps passed');
} finally {
  spawnSync('schtasks', ['/Delete', '/TN', '00system-zero-rounds', '/F'], { stdio: 'ignore' });
  fs.rmSync(base, { recursive: true, force: true, maxRetries: 10, retryDelay: 200 });
}
