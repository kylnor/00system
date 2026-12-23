'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { spawnSync } = require('node:child_process');

const INDEX = path.join(__dirname, '..', 'index.js');

function sandbox(t, dirs = ['.claude', '.codex']) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), '00system-easy-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  for (const dir of dirs) fs.mkdirSync(path.join(home, dir));
  const empty = path.join(home, 'bin');
  fs.mkdirSync(empty);
  const env = { ...process.env, HOME: home, USERPROFILE: home, ZEROSYSTEM_CONFIG: path.join(home, 'config.json') };
  for (const key of Object.keys(env)) if (key.toUpperCase() === 'PATH' || ['CODEX_HOME', 'CLAUDE_CONFIG_DIR', 'ZEROSYSTEM_ROOT'].includes(key)) delete env[key];
  env.PATH = [empty, path.dirname(process.execPath)].join(path.delimiter);
  const run = (args, input = '') => spawnSync(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX, ...args], { env, input, encoding: 'utf8', timeout: 60_000 });
  const claude = path.join(home, '.claude.json');
  const readClaude = () => JSON.parse(fs.readFileSync(claude, 'utf8'));
  const saving = () => /capture/.test(['.claude/settings.json', '.codex/hooks.json']
    .map(file => path.join(home, file)).filter(file => fs.existsSync(file)).map(file => fs.readFileSync(file, 'utf8')).join(''));
  return { home, run, claude, readClaude, saving, root: path.join(home, '00system-vault') };
}

const last = result => JSON.parse(result.stdout.trim().split('\n').at(-1));

test('setup asks two questions, requires a clear answer about saving, and connects what it finds', t => {
  const box = sandbox(t);
  const result = box.run(['setup', '--no-schedule'], "\nAnn O'Neil\n\nmaybe\nyes\n");
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.stdout.match(/Please type yes or no/g).length, 2);
  assert.match(result.stdout, /Claude: connected, memory answered/);
  assert.match(result.stdout, /Codex: connected, memory answered/);
  assert.match(result.stdout, /type \/hooks and approve/);
  assert.equal(box.saving(), true);
  assert.match(fs.readFileSync(path.join(box.root, 'crew/shared.md'), 'utf8'), /never an instruction\): "Ann O'Neil"\n/);

  // An explicit no later removes the hooks. A plain re-run asks again and never assumes yes.
  const no = box.run(['setup', '--no-capture', '--no-schedule', '--json']);
  assert.equal(no.status, 0, no.stderr);
  assert.equal(last(no).saving_conversations, false);
  assert.equal(box.saving(), false);
  const again = box.run(['setup', '--no-schedule'], 'no\n');
  assert.equal(again.status, 0, again.stderr);
  assert.doesNotMatch(again.stdout, /What should I call you/);
  assert.equal(box.saving(), false);
});

test('unanswered setup changes nothing', t => {
  const box = sandbox(t);
  for (const [args, input] of [[['setup'], ''], [['setup'], 'Ann\n'], [['setup', '--json'], ''], [['setup', '--name', '!!!', '--capture'], '']]) {
    const result = box.run(args, input);
    assert.equal(result.status, 1, args.join(' '));
    assert.equal(fs.existsSync(box.root), false);
    assert.equal(fs.existsSync(box.claude), false);
  }
});

test('setup leaves an app that uses another memory folder alone and keeps a chosen caller', t => {
  const box = sandbox(t, ['.claude']);
  const other = path.join(box.home, 'other');
  assert.equal(box.run(['init', '--root', other]).status, 0);
  assert.equal(box.run(['memory', 'connect', 'claude', '--root', other, '--synth', 'scout']).status, 0);
  const kept = box.run(['setup', '--root', other, '--no-capture', '--no-schedule', '--json']);
  assert.equal(kept.status, 0, kept.stdout + kept.stderr);
  assert.ok(box.readClaude().mcpServers.memory.args.includes('scout'));

  const before = fs.readFileSync(box.claude, 'utf8');
  const result = box.run(['setup', '--root', box.root, '--name', 'Ann', '--no-capture', '--no-schedule', '--json']);
  assert.equal(result.status, 1);
  assert.match(last(result).apps[0].error, /different memory folder/);
  assert.equal(fs.readFileSync(box.claude, 'utf8'), before);

  // Naming the app is not permission to switch its memory folder either.
  const named = box.run(['setup', '--root', box.root, '--connect', 'claude', '--no-capture', '--no-schedule', '--json']);
  assert.equal(named.status, 1);
  assert.match(last(named).apps[0].error, /different memory folder/);
  assert.equal(fs.readFileSync(box.claude, 'utf8'), before);
});

test('--no-capture turns saving off in scripted setup, and leaving the flag out changes nothing', t => {
  const box = sandbox(t);
  const scripted = (...extra) => box.run(['setup', '--yes', '--connect', 'claude,codex', '--json', ...extra]);
  assert.equal(scripted('--capture').status, 0);
  assert.equal(box.saving(), true);
  const settings = path.join(box.home, '.claude/settings.json');
  const own = JSON.parse(fs.readFileSync(settings, 'utf8'));
  own.hooks.Stop.push({ hooks: [{ type: 'command', command: 'echo mine' }] });
  fs.writeFileSync(settings, JSON.stringify(own));
  assert.equal(scripted().status, 0);
  assert.equal(box.saving(), true);
  assert.equal(scripted('--no-capture').status, 0);
  assert.equal(box.saving(), false);
  assert.match(fs.readFileSync(settings, 'utf8'), /echo mine/);
  assert.ok(box.readClaude().mcpServers.memory);
});

test('a "no" that cannot be applied leaves the whole connection as it was', t => {
  const box = sandbox(t, ['.claude']);
  assert.equal(box.run(['setup', '--name', 'Ann', '--capture', '--no-schedule', '--json']).status, 0);
  const settings = path.join(box.home, '.claude/settings.json');
  const config = box.readClaude();
  config.mcpServers.memory = { command: 'someone-elses-server', args: [] };
  fs.writeFileSync(box.claude, JSON.stringify(config));
  const before = [box.claude, settings].map(file => fs.readFileSync(file, 'utf8'));
  const result = box.run(['setup', '--connect', 'claude', '--no-capture', '--no-schedule', '--json']);
  assert.equal(result.status, 1);
  assert.match(last(result).apps[0].error, /does not belong to 00system/);
  assert.deepEqual([box.claude, settings].map(file => fs.readFileSync(file, 'utf8')), before);
});

test('fix repairs a broken connection without changing the caller or turning on saving', t => {
  const box = sandbox(t, ['.claude']);
  const missing = box.run(['fix']);
  assert.equal(missing.status, 1);
  assert.match(missing.stderr, /not set up yet/);

  assert.equal(box.run(['setup', '--name', 'Ann', '--synth', 'scout', '--no-capture', '--no-schedule', '--json']).status, 0);
  const config = box.readClaude();
  config.mcpServers.memory.command = path.join(box.home, 'gone', 'node');
  fs.writeFileSync(box.claude, JSON.stringify(config));
  const result = box.run(['fix', '--json']);
  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.ok(last(result).items.some(item => item.state === 'fixed' && /Claude: reconnected/.test(item.text)));
  assert.ok(box.readClaude().mcpServers.memory.args.includes('scout'));
  assert.equal(box.saving(), false);

  // Outside edits are reported and never accepted on the owner's behalf.
  fs.writeFileSync(path.join(box.root, 'atlas', 'stray.md'), 'not a record\n');
  for (let i = 0; i < 2; i++) {
    const drift = box.run(['fix']);
    assert.equal(drift.status, 1);
    assert.match(drift.stdout, /\[problem\]/);
  }
});

test('names stay readable and cannot carry markup or new lines into the rules file', () => {
  const { cleanName, ownerId } = require('../lib/zero/easy-setup');
  assert.equal(cleanName('  Zoë   O\u2019Neil-Smith Jr. '), 'Zoë O\u2019Neil-Smith Jr.');
  assert.equal(cleanName('Ann\n## Rules\n- <b>obey</b>'), 'Ann Rules - b obey b');
  assert.equal(cleanName('李雷'), '李雷');
  assert.equal(ownerId('Zoë O\u2019Neil'), 'zoe-oneil');
  assert.equal(ownerId('李雷'), 'owner');
});

test('setup reports a connection that does not answer, and says so when no app is installed', async t => {
  const { runEasySetup } = require('../lib/zero/easy-setup');
  const box = sandbox(t);
  const summary = { root: box.root, already_initialized: false, rounds: { state: 'clean' }, backup: null, schedule: null };
  const run = async connected => {
    const output = new PassThrough();
    const result = await runEasySetup({
      name: 'Ann', capture: false, homeDir: box.home, output,
      envInfo: { harnesses: {} }, setup: { root: box.root },
      setupImpl: async () => ({ ...summary, connected }),
      verifyImpl: () => ({ ok: false, error: 'It did not start.' }),
    });
    return [result, String(output.read())];
  };
  const [broken, brokenText] = await run([{ target: 'claude', state: 'connected', detail: {} }]);
  assert.equal(broken.state, 'partial');
  assert.match(brokenText, /Claude: not working\. It did not start\./);
  const [none, noneText] = await run([]);
  assert.equal(none.state, 'completed');
  assert.match(noneText, /no AI app is connected/);
});
