'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

const {
  pathsOverlap,
  samePath,
  fileIdentity,
  renameWithRetry,
  windowsShellArg,
  windowsProcessArg,
  assertNotNativeWindows,
} = require('../lib/platform');
const { initialize } = require('../lib/vault/files');
const { connectHarness, disconnectHarness } = require('../lib/vault/connect');
const { scheduleRounds } = require('../lib/zero/rounds');
const { detectCloudSyncPath, detectEnvironment } = require('../lib/zero/setup');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');
const PROGRAM_FILES_NODE = 'C:\\Program Files\\nodejs\\node.exe';

function makeVault(t, name = 'vault') {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), '00system-win-'));
  t.after(() => fs.rmSync(base, { recursive: true, force: true }));
  const root = path.join(base, name);
  initialize(root, { synth: 'assistant', owner: 'owner', saveConfig: false });
  return { base, root };
}

function harnessPaths(base) {
  return { configPath: path.join(base, 'config'), hooksPath: path.join(base, 'hooks.json') };
}

const readHooks = paths => JSON.parse(fs.readFileSync(paths.hooksPath, 'utf8')).hooks;

test('path comparisons follow Windows rules: case, drives and sibling prefixes', () => {
  const win = path.win32;
  assert.equal(pathsOverlap('C:\\Users\\Ann\\vault', 'c:\\users\\ann\\VAULT\\backup', win), true);
  assert.equal(pathsOverlap('C:\\vault\\copy', 'C:\\vault', win), true);
  assert.equal(pathsOverlap('C:\\vault', 'C:\\vault-backup', win), false);
  assert.equal(pathsOverlap('C:\\vault', 'D:\\vault', win), false);
  assert.equal(pathsOverlap('C:\\', 'C:\\vault', win), true);
  assert.equal(samePath('C:\\Users\\Ann\\vault', 'c:\\users\\ann\\vault\\', win), true);
  assert.equal(pathsOverlap('/a/vault', '/a/VAULT', path.posix), false);
  assert.equal(pathsOverlap('/a/vault', '/a/..vault', path.posix), false);
  assert.equal(pathsOverlap('/a', '/a/..vault', path.posix), true);
});

test('a file has one identity by path and by descriptor, and a replacement has another', t => {
  const { base } = makeVault(t);
  const file = path.join(base, 'locked');
  fs.writeFileSync(file, 'one');
  const fd = fs.openSync(file, 'r+');
  try {
    assert.equal(fileIdentity(fd), fileIdentity(file));
    fs.writeFileSync(`${file}-2`, 'two');
    assert.notEqual(fileIdentity(fd), fileIdentity(`${file}-2`));
    assert.equal(fileIdentity(path.join(base, 'missing')), null);
  } finally {
    fs.closeSync(fd);
  }
});

test('a rename blocked by another program is retried on Windows only, and gives up eventually', t => {
  const { base } = makeVault(t);
  const from = path.join(base, 'from');
  const to = path.join(base, 'to');
  const rename = fs.renameSync;
  let blocks = 2;
  let calls = 0;
  fs.renameSync = (...args) => {
    calls++;
    if (blocks-- > 0) throw Object.assign(new Error('busy'), { code: 'EPERM' });
    return rename(...args);
  };
  try {
    fs.writeFileSync(from, 'x');
    renameWithRetry(from, to, { windows: true });
    assert.equal(calls, 3);
    assert.equal(fs.readFileSync(to, 'utf8'), 'x');
    blocks = 1; calls = 0;
    assert.throws(() => renameWithRetry(to, from, { windows: false }), /busy/);
    assert.equal(calls, 1);
    blocks = 99; calls = 0;
    assert.throws(() => renameWithRetry(to, from, { windows: true, attempts: 3 }), /busy/);
    assert.equal(calls, 3);
  } finally {
    fs.renameSync = rename;
  }
});

test('Windows quoting for shells and for direct process arguments', () => {
  assert.equal(windowsShellArg('C:\\Users\\ann\\vault'), 'C:\\Users\\ann\\vault');
  assert.equal(windowsShellArg("C:\\Users\\Ann O'Neil\\vault"), '"C:\\Users\\Ann O\'Neil\\vault"');
  assert.equal(windowsShellArg("C:\\$x 'y'"), "'C:\\$x ''y'''");
  assert.equal(windowsShellArg(''), '""');
  assert.equal(windowsProcessArg('plain'), 'plain');
  assert.equal(windowsProcessArg('C:\\a b\\'), '"C:\\a b\\\\"');
  assert.equal(windowsProcessArg('say "hi"'), '"say \\"hi\\""');
});

test('Claude capture hooks on Windows start node directly, reconnect cleanly and disconnect', t => {
  const { base, root } = makeVault(t, 'my 100% vault');
  const paths = harnessPaths(base);
  const foreign = { type: 'command', command: 'echo keep-me' };
  fs.writeFileSync(paths.hooksPath, JSON.stringify({ hooks: { Stop: [{ hooks: [foreign] }] } }));
  const options = { root, synth: 'assistant', paths, platform: 'win32', nodeBin: PROGRAM_FILES_NODE };
  connectHarness('claude', options);
  connectHarness('claude', options);
  for (const [event, groups] of Object.entries(readHooks(paths))) {
    const ours = groups.flatMap(g => g.hooks).filter(h => h.command !== foreign.command);
    assert.equal(ours.length, 1, `${event} has one 00system hook after reconnecting`);
    assert.equal(ours[0].args.includes('--hook'), true);
    assert.equal(ours[0].args[ours[0].args.indexOf('--root') + 1], root);
    assert.doesNotMatch(ours[0].command, /["']/);
  }
  disconnectHarness('claude', { paths });
  assert.deepEqual(Object.values(readHooks(paths)).flat().flatMap(g => g.hooks), [foreign]);
});

test('Codex capture hooks on Windows start with a plain word and refuse unsafe setups before writing', t => {
  const { base, root } = makeVault(t, "Ann O'Neil vault");
  const paths = harnessPaths(base);
  const connect = extra => connectHarness('codex', {
    root, synth: 'assistant', paths, platform: 'win32', nodeBin: PROGRAM_FILES_NODE,
    findNode: () => PROGRAM_FILES_NODE, isSupportedNode: () => true, ...extra,
  });
  assert.throws(() => connect({ findNode: () => null }), /needs a supported `node` on PATH/);
  assert.throws(() => connect({ isSupportedNode: () => false }), /needs a supported `node` on PATH/);
  assert.equal(fs.existsSync(paths.configPath), false, 'a refused connection writes nothing');

  const result = connect({});
  assert.match(result.next_step, /\/hooks/);
  const command = readHooks(paths).Stop[0].hooks[0].command;
  assert.match(command, /^node --no-warnings=ExperimentalWarning /);
  assert.ok(command.includes(`--root "${root}"`));
  disconnectHarness('codex', { paths });
  assert.deepEqual(readHooks(paths).Stop, []);

  const percent = makeVault(t, 'my 100% vault');
  const percentPaths = harnessPaths(percent.base);
  const unsafe = { root: percent.root, paths: percentPaths };
  assert.throws(() => connect(unsafe), /cannot use a path containing/);
  assert.equal(fs.existsSync(percentPaths.configPath), false);
  assert.equal(connect({ ...unsafe, noHooks: true }).state, 'connected', 'memory access without capture still works');
});

test('hook mode captures silently and never fails the session that ran it', t => {
  const { base, root } = makeVault(t);
  const run = (args, input) => spawnSync(process.execPath, [
    '--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', 'capture', '--hook', ...args,
  ], { encoding: 'utf8', input, env: { ...process.env, ZEROSYSTEM_WORKER: '' } });
  const payload = JSON.stringify({
    hook_event_name: 'UserPromptSubmit', session_id: 'hook-mode', prompt: 'Remember the synthetic lighthouse schedule for tomorrow.',
  });
  const args = ['--root', root, '--harness', 'codex', '--caller', 'assistant'];
  const events = () => fs.readdirSync(path.join(root, 'sources/events'), { recursive: true }).filter(f => f.endsWith('.md'));
  for (const [hookArgs, input] of [
    [args, 'not json'],
    [['--root', path.join(base, 'missing'), '--harness', 'codex', '--caller', 'assistant'], payload],
    [args, payload],
  ]) {
    const result = run(hookArgs, input);
    assert.deepEqual([result.status, result.stdout, result.stderr], [0, '', '']);
  }
  assert.equal(events().length, 1);
});

test('Windows daily rounds register, report and remove a Task Scheduler task', t => {
  const { base, root } = makeVault(t, 'my & vault');
  let task = null;
  let registered = null;
  let listFails = false;
  const calls = [];
  const runner = (command, args) => {
    calls.push(args[0]);
    assert.match(command, /System32\\schtasks\.exe$/);
    const ok = (stdout = '') => ({ status: 0, stdout, stderr: '' });
    const fail = { status: 1, stdout: '', stderr: 'FEHLER: Datei nicht gefunden.' };
    if (args[0] === '/Create') {
      registered = args[args.indexOf('/XML') + 1];
      task = fs.readFileSync(registered);
      return ok();
    }
    if (args[0] === '/Delete') { task = null; return ok(); }
    if (args.includes('/TN')) return task ? ok(task.toString('utf16le')) : fail;
    return listFails ? fail : ok('"\\Other","N/A","Ready"\r\n');
  };
  const schedule = (action, extra) => scheduleRounds(root, action, { platform: 'win32', homeDir: base, runner, ...extra });

  assert.equal(schedule('status').state, 'unscheduled');
  assert.equal(schedule('on', { dryRun: true }).state, 'dry_run');
  assert.equal(task, null);
  const on = schedule('on', { time: '07:30', notify: true });
  assert.equal(on.state, 'scheduled');
  assert.deepEqual([...task.subarray(0, 2)], [0xff, 0xfe], 'schtasks needs UTF-16 with a byte order mark');
  assert.match(on.task_content, /<StartBoundary>2026-01-01T07:30:00</);
  assert.match(on.task_content, /<StartWhenAvailable>true</);
  assert.match(on.task_content, /my &amp; vault&quot; --notify<\/Arguments>/);
  assert.equal(fs.existsSync(path.dirname(registered)), false, 'temporary task file is removed');
  assert.equal(schedule('status').state, 'scheduled');
  task = Buffer.from(on.task_content.replace(/<Enabled>true<\/Enabled>(?=\s*<ExecutionTimeLimit>)/, '<Enabled>false</Enabled>'), 'utf16le');
  assert.equal(schedule('status').state, 'files_written_only', 'a disabled task is not reported as scheduled');
  assert.equal(schedule('off').state, 'unscheduled');
  assert.equal(task, null);
  calls.length = 0;
  assert.equal(schedule('off').state, 'unscheduled');
  assert.equal(calls.includes('/Delete'), false);

  listFails = true;
  assert.equal(schedule('status').state, 'scheduler_error');
  assert.equal(schedule('off').state, 'scheduler_error');
  const failed = schedule('on', { runner: () => ({ status: 1, stdout: '', stderr: 'Access is denied.' }) });
  assert.equal(failed.state, 'scheduler_error');
  assert.match(failed.scheduler_error, /Access is denied/);

  const percent = makeVault(t, 'my 100% vault');
  assert.throws(() => scheduleRounds(percent.root, 'on', { platform: 'win32', homeDir: base, runner }), /cannot run a path containing %/);
  assert.throws(() => scheduleRounds(root, 'on', { platform: 'freebsd', homeDir: base }), /not supported on freebsd/);
});

test('one vault never reports, replaces or removes the daily task of another', t => {
  const first = makeVault(t, "Zo\u00eb's vault");
  const second = makeVault(t);
  let task = null;
  const runner = (command, args) => {
    if (args[0] === '/Create') task = fs.readFileSync(args[args.indexOf('/XML') + 1]).toString('utf16le');
    if (args[0] === '/Delete') task = null;
    // Accented letters do not survive the console code page.
    const stdout = args[0] === '/Query' && args.includes('/TN') ? (task || '').replace(/[^\0-\x7f]/g, '?') : '';
    return { status: args.includes('/TN') && args[0] === '/Query' && !task ? 1 : 0, stdout, stderr: '' };
  };
  const schedule = ({ root }, action) => scheduleRounds(root, action, { platform: 'win32', homeDir: first.base, runner });

  assert.equal(schedule(first, 'on').state, 'scheduled');
  const original = task;
  const status = schedule(second, 'status');
  assert.equal(status.state, 'unscheduled');
  assert.equal(path.basename(status.configured_root), "Zo\u00eb's vault");
  const refused = schedule(second, 'on');
  assert.equal(refused.state, 'scheduler_error');
  assert.match(refused.scheduler_error, /already run for another vault/);
  assert.equal(schedule(second, 'off').state, 'unscheduled');
  assert.equal(task, original);

  assert.equal(schedule(first, 'status').state, 'scheduled');
  assert.equal(schedule(first, 'on').state, 'scheduled', 'the same vault can change its own task');
  fs.rmSync(first.root, { recursive: true });
  assert.equal(schedule(second, 'status').state, 'unscheduled');
  assert.equal(schedule(second, 'on').state, 'scheduled', 'a task left by a deleted vault is replaced');
  assert.equal(schedule(second, 'off').state, 'unscheduled');
  assert.equal(task, null);

  task = '<Task><Description>Something else</Description></Task>';
  assert.match(schedule(second, 'on').scheduler_error, /not created by 00system/);
  assert.equal(schedule(second, 'off').state, 'unscheduled');
  assert.ok(task);
});

test('setup finds Windows installs and recognises a OneDrive vault path', t => {
  const { base } = makeVault(t);
  const app = path.join(base, 'Local', 'Programs', 't3-code-desktop');
  fs.mkdirSync(app, { recursive: true });
  const found = detectEnvironment({
    homeDir: base, platform: 'win32', env: { LOCALAPPDATA: path.join(base, 'Local') },
    findCommand: () => null, checkDockerDaemon: false,
  });
  assert.equal(found.t3Code.installed, true);
  assert.equal(detectCloudSyncPath(path.join(base, 'OneDrive', 'Documents', 'vault')).provider, 'OneDrive');
});

test('features that need Linux or macOS say so on native Windows', () => {
  assert.throws(() => assertNotNativeWindows('The lab', 'win32'), /The lab does not run on native Windows yet\. Use it inside WSL 2/);
  assert.doesNotThrow(() => assertNotNativeWindows('The lab', 'darwin'));
  if (process.platform !== 'win32') return;
  for (const args of [['lab', 'inspect', '.'], ['gateway', 'probe']]) {
    const refused = spawnSync(process.execPath, [INDEX_JS, ...args], { encoding: 'utf8' });
    assert.equal(refused.status, 1);
    assert.match(refused.stderr, /does not run on native Windows yet/);
    assert.equal(spawnSync(process.execPath, [INDEX_JS, args[0], '--help'], { encoding: 'utf8' }).status, 0);
  }
});
