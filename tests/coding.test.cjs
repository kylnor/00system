'use strict';

const test = require('node:test');
// Tests must never reach a developer's real harness config.
delete process.env.CODEX_HOME;
delete process.env.CLAUDE_CONFIG_DIR;
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { spawnSync } = require('node:child_process');

const { parseMaxRounds } = require('../lib/coding/settings');
const { splitCommands, analyze } = require('../lib/coding/hook');
const { MAX_FILE } = require('../lib/vault/files');
const { runSetupWizard, detectEnvironment } = require('../lib/zero/setup');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');
const BEGIN = '<!-- 00system:coding:begin -->';

// Every test gets its own HOME and config, so nothing outside the temp directory is touched.
function sandbox() {
  const base = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), '00system-coding-test-'));
  fs.chmodSync(base, 0o700);
  const home = path.join(base, 'home');
  fs.mkdirSync(home, { mode: 0o700 });
  const env = {
    ...process.env,
    HOME: home,
    USERPROFILE: home,
    ZEROSYSTEM_CONFIG: path.join(home, '.config', '00system', 'config.json'),
  };
  delete env.ZEROSYSTEM_VAULT;
  delete env['00SYSTEM_VAULT'];
  const vault = path.join(base, 'vault');
  const run = (args, input) => spawnSync(
    process.execPath,
    ['--no-warnings=ExperimentalWarning', INDEX_JS, ...args],
    { encoding: 'utf8', env, input, timeout: 60_000 },
  );
  const ok = args => {
    const res = run(args);
    assert.equal(res.status, 0, `00system ${args.join(' ')}\n${res.stderr}`);
    return JSON.parse(res.stdout);
  };
  const setup = (...extra) => ok([
    'setup', '--yes', '--json', '--root', vault, '--owner', 'alex', '--synth', 'pilot',
    '--backup', 'skip', '--no-schedule', ...(extra.includes('--connect') ? [] : ['--connect', 'skip']), ...extra,
  ]);
  const read = relative => fs.readFileSync(path.join(vault, relative), 'utf8');
  const exists = relative => fs.existsSync(path.join(vault, relative));
  const hooks = relative => {
    const file = path.join(home, relative);
    if (!fs.existsSync(file)) return [];
    const events = JSON.parse(fs.readFileSync(file, 'utf8')).hooks || {};
    return Object.entries(events).flatMap(([event, groups]) => groups.flatMap(
      group => group.hooks.map(hook => ({ event, command: hook.command })),
    ));
  };
  const guards = relative => hooks(relative).filter(hook => hook.command.includes(' guard hook --root '));
  const hook = (command, cwd = base) => run(
    ['guard', 'hook', '--root', vault],
    JSON.stringify({ tool_name: 'Bash', tool_input: { command }, cwd }),
  );
  return { base, home, vault, env, run, ok, setup, read, exists, hooks, guards, hook, cleanup: () => fs.rmSync(base, { recursive: true, force: true }) };
}

function withSandbox(fn) {
  return async () => {
    const box = sandbox();
    try {
      await fn(box);
    } finally {
      box.cleanup();
    }
  };
}

test('parseMaxRounds accepts only plain whole numbers from 1 to 20', () => {
  assert.equal(parseMaxRounds('1'), 1);
  assert.equal(parseMaxRounds('20'), 20);
  for (const bad of ['0', '21', '-1', '8.0', '1e1', ' 8', 'eight', '', 2.5, null]) {
    assert.throws(() => parseMaxRounds(bad), /whole number from 1 to 20/, String(bad));
  }
});

test('setup leaves non-coders alone and rejects bad coding flags without writing anything', withSandbox(box => {
  const base = ['setup', '--yes', '--root', box.vault, '--backup', 'skip', '--connect', 'skip', '--no-schedule'];
  for (const [extra, pattern] of [
    [['--coding', '--max-review-rounds', '0'], /whole number from 1 to 20/],
    [['--coding', '--max-review-rounds', '8.5'], /whole number from 1 to 20/],
    [['--coding', '--max-review-rounds'], /Missing value for --max-review-rounds/],
    [['--coding', '--no-coding'], /Cannot combine `--coding` and `--no-coding`/],
    [['--max-review-rounds', '5'], /`--max-review-rounds` requires `--coding`/],
    [['--codings'], /Unknown option/],
  ]) {
    const res = box.run([...base, ...extra]);
    assert.equal(res.status, 1, extra.join(' '));
    assert.match(res.stderr, pattern);
  }
  assert.equal(fs.existsSync(box.vault), false);

  const summary = box.setup();
  assert.deepEqual(summary.coding, { state: 'disabled' });
  assert.equal(box.exists('crew/coding.md'), false);
  assert.equal(box.read('crew/shared.md').includes(BEGIN), false);
  assert.equal(JSON.parse(fs.readFileSync(box.env.ZEROSYSTEM_CONFIG, 'utf8')).coding, undefined);
}));

test('setup --coding is idempotent, keeps custom edits, and --no-coding removes only what it added', withSandbox(box => {
  box.setup();
  const sharedFile = path.join(box.vault, 'crew', 'shared.md');
  const original = `${box.read('crew/shared.md')}\n## Mine\nKeep this line.\n`;
  fs.writeFileSync(sharedFile, original);

  const first = box.setup('--coding', '--max-review-rounds', '5');
  assert.equal(first.coding.state, 'enabled');
  assert.equal(first.coding.max_review_rounds, 5);
  assert.match(box.read('crew/coding.md'), /Hard stop/i);
  assert.match(box.read('crew/coding.md'), /\b5\b/);
  assert.equal(box.read('crew/coding.md').includes('{{'), false);
  const enabled = box.read('crew/shared.md');
  assert.ok(enabled.startsWith(original.trimEnd()));
  assert.equal(enabled.split(BEGIN).length, 2);

  // A re-run without a flag keeps the choice and the cap.
  assert.equal(box.setup().coding.max_review_rounds, 5);
  box.setup('--coding');
  assert.equal(box.read('crew/shared.md'), enabled);
  assert.equal(box.ok(['coding', 'status', '--root', box.vault]).max_review_rounds, 5);

  const outside = `${enabled}\nAdded after the block.\n`;
  fs.writeFileSync(sharedFile, outside);
  fs.appendFileSync(path.join(box.vault, 'crew', 'coding.md'), '\nMy own rule.\n');
  const off = box.setup('--no-coding');
  assert.equal(off.coding.state, 'disabled');
  const after = box.read('crew/shared.md');
  assert.equal(after.includes(BEGIN), false);
  assert.match(after, /Keep this line\./);
  assert.match(after, /Added after the block\./);
  assert.match(box.read('crew/coding.md'), /My own rule\./);

  // The vault path survives every config write.
  assert.equal(JSON.parse(fs.readFileSync(box.env.ZEROSYSTEM_CONFIG, 'utf8')).vault, box.vault);
}));

test('interactive setup asks about coding with default No, then takes a validated cap', withSandbox(async box => {
  const previous = process.env.ZEROSYSTEM_CONFIG;
  process.env.ZEROSYSTEM_CONFIG = box.env.ZEROSYSTEM_CONFIG;
  try {
    const wizard = async (root, answers) => {
      const input = new PassThrough();
      const output = new PassThrough();
      let transcript = '';
      output.on('data', chunk => { transcript += chunk.toString('utf8'); });
      for (const line of answers) input.write(`${line}\n`);
      input.end();
      const result = await runSetupWizard({
        root,
        input,
        output,
        homeDir: box.home,
        platform: 'linux',
        envInfo: detectEnvironment({ homeDir: box.home, platform: 'linux', findCommand: () => null, checkDockerDaemon: false }),
      });
      return { result, transcript };
    };

    const quiet = await wizard(path.join(box.base, 'plain'), ['alex', 'pilot', 'default', 'skip', 'skip', '', 'n']);
    assert.match(quiet.transcript, /Do you use AI agents to write code or open pull requests\? Enable Coding Guardrails \[y\/N\]/);
    assert.equal(quiet.result.coding.state, 'disabled');
    assert.equal(fs.existsSync(path.join(box.base, 'plain', 'crew', 'coding.md')), false);

    const coder = await wizard(path.join(box.base, 'coder'), ['alex', 'pilot', 'default', 'skip', 'skip', 'y', '99', '4', 'n']);
    assert.match(coder.transcript, /Enter a whole number from 1 to 20\./);
    assert.equal(coder.result.coding.state, 'enabled');
    assert.equal(coder.result.coding.max_review_rounds, 4);

    const defaulted = await wizard(path.join(box.base, 'default-cap'), ['alex', 'pilot', 'default', 'skip', 'skip', 'y', '', 'n']);
    assert.equal(defaulted.result.coding.max_review_rounds, 8);
  } finally {
    if (previous === undefined) delete process.env.ZEROSYSTEM_CONFIG;
    else process.env.ZEROSYSTEM_CONFIG = previous;
  }
}));

test('guard counts to the cap, blocks round N+1, and only reset clears it', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '2');
  const root = ['--root', box.vault];
  const ref = 'acme/widgets@feature';

  assert.equal(box.ok(['guard', 'record', ref, ...root]).rounds, 1);
  assert.equal(box.ok(['guard', 'record', ref, ...root]).state, 'at_cap');
  assert.equal(box.ok(['guard', 'check', ref, ...root]).allowed, true);

  const third = box.run(['guard', 'record', ref, ...root]);
  assert.equal(third.status, 2);
  assert.match(third.stderr, /STOP\. acme\/widgets@feature has used its 2 review rounds/);
  assert.match(third.stderr, /Stop watching the pull request, cancel pending reviews/);
  assert.match(third.stderr, /00system guard reset acme\/widgets@feature/);
  assert.equal(box.run(['guard', 'check', ref, ...root]).status, 2);
  // Once refused, switching kind is not a way around it.
  assert.equal(box.run(['guard', 'record', ref, '--kind', 'push', ...root]).status, 2);

  const status = box.ok(['guard', 'status', ...root]);
  assert.equal(status.tripped.length, 1);
  assert.equal(status.tripped[0].state, 'tripped');

  assert.equal(box.ok(['guard', 'reset', ref, ...root]).state, 'reset');
  assert.equal(box.ok(['guard', 'record', ref, ...root]).rounds, 1);

  assert.match(box.run(['guard', 'record', ref, '--kind', 'merge', ...root]).stderr, /`--kind` must be/);
  assert.match(box.run(['guard', 'record', ...root]).stderr, /takes exactly one <ref>/);
  assert.match(box.run(['guard', 'record', ref, '--force', 'x', ...root]).stderr, /Unknown option/);
  assert.match(box.run(['guard', 'reset', 'nothing@here', ...root]).stderr, /No guard counter/);

  // A damaged counter file must not read as a fresh start.
  fs.writeFileSync(path.join(box.vault, '.00system', 'coding-guard.json'), '{oops', { mode: 0o600 });
  const damaged = box.run(['guard', 'record', ref, ...root]);
  assert.equal(damaged.status, 1);
  assert.match(damaged.stderr, /damaged/);
}));

test('guard hooks install beside capture hooks, uninstall cleanly, and Antigravity says rules-only', withSandbox(box => {
  box.setup();
  box.ok(['memory', 'connect', 'claude', '--root', box.vault, '--capture']);
  const captureBefore = box.hooks('.claude/settings.json');
  assert.ok(captureBefore.length > 0);
  assert.equal(box.guards('.claude/settings.json').length, 0);

  // Enabling reaches an already connected tool; connecting afterwards covers a new one.
  const enabled = box.ok(['coding', 'enable', '--root', box.vault]);
  assert.equal(enabled.harnesses.find(h => h.harness === 'claude').guard_hook, 'installed');
  const codex = box.ok(['memory', 'connect', 'codex', '--root', box.vault]);
  assert.equal(codex.guard_hook, 'installed_needs_trust');
  assert.match(codex.guard_note, /\/hooks/);
  const antigravity = box.ok(['memory', 'connect', 'antigravity', '--root', box.vault]);
  assert.equal(antigravity.guard_hook, 'unavailable');
  assert.match(antigravity.guard_note, /rules-only \(prompt-governed\)/);

  box.ok(['coding', 'enable', '--root', box.vault]);
  const status = box.ok(['coding', 'status', '--root', box.vault]);
  assert.equal(status.harnesses.find(h => h.harness === 'codex').guard_hook, 'installed_needs_trust');
  for (const file of ['.claude/settings.json', '.codex/hooks.json']) {
    assert.equal(box.guards(file).length, 1, file);
    assert.equal(box.guards(file)[0].event, 'PreToolUse');
  }
  for (const entry of captureBefore) {
    assert.ok(box.hooks('.claude/settings.json').some(h => h.command === entry.command));
  }

  const disabled = box.ok(['coding', 'disable', '--root', box.vault]);
  assert.deepEqual(disabled.hooks_removed.sort(), ['claude', 'codex']);
  assert.equal(box.guards('.claude/settings.json').length, 0);
  assert.equal(box.guards('.codex/hooks.json').length, 0);
  assert.equal(box.hooks('.claude/settings.json').length, captureBefore.length);
}));

test('setup --coding --connect wires the guard hook with capture off', withSandbox(box => {
  const summary = box.setup('--coding', '--connect', 'claude,codex,antigravity');
  assert.equal(summary.state, 'completed');
  assert.equal(box.guards('.claude/settings.json').length, 1);
  assert.equal(box.guards('.codex/hooks.json').length, 1);
  assert.equal(box.hooks('.claude/settings.json').length, 1);
  const notes = Object.fromEntries(summary.coding.harnesses.map(h => [h.harness, h.guard_note]));
  assert.match(notes.antigravity, /rules-only \(prompt-governed\)/);
  assert.match(notes.codex, /\/hooks/);
}));

test('hook counts pushes and reviews, blocks past the cap, and keeps reset for humans', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '2');
  const repo = path.join(box.base, 'widgets');
  const git = (...args) => assert.equal(spawnSync('git', ['-C', repo, ...args], { env: box.env }).status, 0, args.join(' '));
  fs.mkdirSync(repo);
  git('init', '--quiet', '--initial-branch=feature');
  git('remote', 'add', 'origin', 'https://github.com/acme/widgets.git');

  assert.equal(box.hook('git status && ls', repo).status, 0);
  assert.equal(box.hook('echo "git push"', repo).status, 0);
  assert.equal(box.hook('git push origin feature', repo).status, 0);
  assert.equal(box.hook('git push', repo).status, 0);
  const blocked = box.hook('git push', repo);
  assert.equal(blocked.status, 2, blocked.stderr);
  assert.match(blocked.stderr, /STOP\. acme\/widgets@feature/);
  assert.equal(box.hook(`cd ${repo} && bash -c 'git push'`).status, 2);
  assert.equal(box.hook('git push origin main', repo).status, 0);

  for (const command of ['00system guard reset acme/widgets@feature', 'npx 00system coding disable']) {
    const res = box.hook(command, repo);
    assert.equal(res.status, 2, command);
    assert.match(res.stderr, /human/i);
  }

  // Bad input fails open with a notice, so a broken payload cannot freeze the shell.
  assert.equal(box.run(['guard', 'hook', '--root', box.vault], 'not json').status, 1);

  box.ok(['coding', 'disable', '--root', box.vault]);
  assert.equal(box.hook('git push', repo).status, 0);
}));

test('command analysis ignores quoted text and comments', () => {
  assert.equal(splitCommands('echo "a && git push"').length, 1);
  assert.equal(analyze('# git push', process.cwd()).actions.length, 0);
  assert.equal(analyze('git commit -m "then git push"', process.cwd()).actions.length, 0);
});

test('morning rounds flags a breaker at the cap, doctor copes, and backup skips the counters', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '1');
  const root = ['--root', box.vault];
  assert.equal(box.run(['zero', 'rounds', ...root]).status, 0);
  box.ok(['guard', 'record', 'acme/widgets#7', ...root]);

  const flagged = box.run(['zero', 'rounds', ...root]);
  assert.equal(flagged.status, 2, flagged.stderr);
  const report = JSON.parse(flagged.stdout);
  assert.deepEqual(report.findings.map(f => f.kind), ['guard_tripped']);
  assert.match(report.findings[0].detail, /acme\/widgets#7 is at 1 of 1/);
  assert.match(report.findings[0].suggested_action, /00system guard reset acme\/widgets#7/);
  assert.doesNotThrow(() => JSON.parse(box.run(['zero', 'doctor', ...root]).stdout));

  const out = path.join(box.base, 'snapshot');
  box.ok(['memory', 'backup', '--out', out, ...root]);
  const copied = fs.readdirSync(out, { recursive: true }).map(String);
  assert.equal(copied.some(name => name.includes('coding-guard')), false);

  box.ok(['guard', 'reset', 'acme/widgets#7', ...root]);
  assert.equal(box.run(['zero', 'rounds', ...root]).status, 0);
}));

// A throwaway repository with one commit on `main` and the named extra branches.
function makeRepo(box, name, branches = []) {
  const repo = path.join(box.base, name);
  fs.mkdirSync(repo);
  const git = (...args) => {
    const res = spawnSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], {
      env: box.env,
      encoding: 'utf8',
    });
    assert.equal(res.status, 0, `git ${args.join(' ')}\n${res.stderr}`);
    return res.stdout.trim();
  };
  git('init', '--quiet', '--initial-branch=main');
  git('remote', 'add', 'origin', `https://github.com/acme/${name}.git`);
  git('commit', '--quiet', '--allow-empty', '-m', 'one');
  for (const branch of branches) git('branch', branch);
  return { repo, git };
}

const refsOf = (command, cwd) => analyze(command, cwd).actions.map(a => `${a.kind} ${a.ref}`).sort();

test('guard hooks follow CODEX_HOME and CLAUDE_CONFIG_DIR', withSandbox(box => {
  box.env.CODEX_HOME = path.join(box.base, 'codex-home');
  box.env.CLAUDE_CONFIG_DIR = path.join(box.base, 'claude-home');
  box.setup('--coding', '--connect', 'claude,codex');
  const guardsAt = file => Object.values(JSON.parse(fs.readFileSync(file, 'utf8')).hooks).flat()
    .flatMap(group => group.hooks).filter(h => h.command.includes(' guard hook --root '));
  const files = [
    path.join(box.env.CODEX_HOME, 'hooks.json'),
    path.join(box.env.CLAUDE_CONFIG_DIR, 'settings.json'),
  ];
  for (const file of files) assert.equal(guardsAt(file).length, 1, file);
  assert.equal(fs.existsSync(path.join(box.env.CLAUDE_CONFIG_DIR, '.claude.json')), true);
  for (const unused of ['.codex', '.claude', '.claude.json']) {
    assert.equal(fs.existsSync(path.join(box.home, unused)), false, unused);
  }
  const status = box.ok(['coding', 'status', '--root', box.vault]);
  assert.deepEqual(status.harnesses.map(h => h.harness).sort(), ['claude', 'codex']);
  box.ok(['coding', 'disable', '--root', box.vault]);
  for (const file of files) assert.equal(guardsAt(file).length, 0, file);
}));

test('connecting another vault retires the guard left by the previous one', withSandbox(box => {
  box.setup('--coding', '--connect', 'claude');
  assert.equal(box.guards('.claude/settings.json').length, 1);
  const other = path.join(box.base, 'other-vault');
  box.ok(['setup', '--yes', '--json', '--root', other, '--owner', 'alex', '--synth', 'pilot',
    '--backup', 'skip', '--no-schedule', '--connect', 'skip', '--no-coding']);
  box.ok(['memory', 'connect', 'claude', '--root', other, '--no-hooks']);
  assert.equal(box.guards('.claude/settings.json').length, 0);

  // Reconnecting a vault keeps its own guard.
  box.ok(['memory', 'connect', 'claude', '--root', box.vault]);
  box.ok(['memory', 'connect', 'claude', '--root', box.vault, '--no-hooks']);
  assert.equal(box.guards('.claude/settings.json').length, 1);
}));

test('a symlinked or malformed hooks file is refused before anything is written', withSandbox(box => {
  box.setup();
  box.ok(['memory', 'connect', 'claude', '--root', box.vault]);
  const settings = path.join(box.home, '.claude', 'settings.json');
  const shared = box.read('crew/shared.md');
  const refused = pattern => {
    const res = box.run(['coding', 'enable', '--root', box.vault]);
    assert.equal(res.status, 1, res.stdout);
    assert.match(res.stderr, pattern);
    assert.equal(box.read('crew/shared.md'), shared);
    assert.equal(box.exists('crew/coding.md'), false);
  };

  const real = path.join(box.base, 'real-settings.json');
  fs.writeFileSync(real, '{}\n');
  fs.mkdirSync(path.dirname(settings), { recursive: true });
  fs.rmSync(settings, { force: true });
  fs.symlinkSync(real, settings);
  refused(/symbolic link/);
  assert.equal(fs.lstatSync(settings).isSymbolicLink(), true);
  assert.equal(fs.readFileSync(real, 'utf8'), '{}\n');

  fs.rmSync(settings);
  for (const bad of ['[]', '{"hooks": []}', '{"hooks": {"PreToolUse": {}}}']) {
    fs.writeFileSync(settings, bad);
    refused(/expected hooks layout/);
    assert.equal(fs.readFileSync(settings, 'utf8'), bad);
  }
}));

test('an unreadable review policy stops enable before the first write', withSandbox(box => {
  box.setup();
  const shared = box.read('crew/shared.md');
  fs.mkdirSync(path.join(box.vault, '.00system'), { recursive: true, mode: 0o700 });
  fs.writeFileSync(path.join(box.vault, '.00system', 'rounds-baseline.json'), '{}', { mode: 0o600 });
  fs.rmSync(path.join(box.vault, '.00system', 'rounds-baseline.json'));
  fs.symlinkSync(path.join(box.base, 'elsewhere'), path.join(box.vault, '.00system', 'rounds-baseline.json'));
  const res = box.run(['coding', 'enable', '--root', box.vault]);
  assert.equal(res.status, 1, res.stdout);
  assert.equal(box.read('crew/shared.md'), shared);
  assert.equal(box.exists('crew/coding.md'), false);
}));

test('enable then disable restores shared.md byte for byte and marks a kept guide off', withSandbox(box => {
  box.setup();
  const root = ['--root', box.vault];
  const sharedFile = path.join(box.vault, 'crew', 'shared.md');
  for (const original of ['# Shared\n', '# Shared', '# Shared\n\n\n', '# Shared\r\nCRLF line\r\n', '']) {
    fs.writeFileSync(sharedFile, original);
    box.ok(['coding', 'enable', ...root]);
    box.ok(['coding', 'disable', ...root]);
    assert.equal(box.read('crew/shared.md'), original, JSON.stringify(original));
  }

  box.ok(['coding', 'enable', ...root]);
  const guideFile = path.join(box.vault, 'crew', 'coding.md');
  fs.appendFileSync(guideFile, '\nMy own rule.\n');
  const edited = box.read('crew/coding.md');
  assert.equal(box.ok(['coding', 'disable', ...root]).rules.guide, 'kept_custom');
  const off = box.read('crew/coding.md');
  assert.match(off, /guardrails are off/);
  assert.ok(off.endsWith(edited));
  box.ok(['coding', 'disable', ...root]);
  assert.equal(box.read('crew/coding.md'), off);
  assert.equal(box.ok(['coding', 'enable', ...root]).rules.guide, 'kept_custom');
  assert.equal(box.read('crew/coding.md'), edited);
}));

test('counters reject a bad shape and are never silently evicted', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '2');
  const stateFile = path.join(box.vault, '.00system', 'coding-guard.json');
  const write = refs => fs.writeFileSync(stateFile, JSON.stringify({ schema: 1, refs }), { mode: 0o600 });
  write([]);
  assert.match(box.run(['guard', 'status', '--root', box.vault]).stderr, /damaged/);

  const entry = updated => ({ review: 1, push: 0, refused: 0, updated_at: updated });
  const full = updated => Object.fromEntries(Array.from({ length: 500 }, (_, i) => [`acme/r@b${i}`, entry(updated)]));
  const count = () => Object.keys(JSON.parse(fs.readFileSync(stateFile, 'utf8')).refs).length;

  write(full(new Date().toISOString()));
  const record = () => box.run(['guard', 'record', 'acme/r@new', '--root', box.vault]);
  const full500 = record();
  assert.equal(full500.status, 1, full500.stdout);
  assert.match(full500.stderr, /counter file is full \(limit 500 refs/);
  assert.equal(count(), 500);

  const old = full('2000-01-01T00:00:00.000Z');
  old['acme/r@b0'] = { review: 2, push: 0, refused: 0, updated_at: '1999-01-01T00:00:00.000Z' };
  write(old);
  const made = record();
  assert.equal(made.status, 0, made.stderr);
  const kept = JSON.parse(fs.readFileSync(stateFile, 'utf8')).refs;
  assert.equal(count(), 500);
  assert.ok(kept['acme/r@b0'], 'a counter at the cap is not evicted');
}));

test('multi-branch pushes count each changed branch on the remote they go to', withSandbox(box => {
  const { repo, git } = makeRepo(box, 'widgets', ['one', 'two', 'same']);
  git('remote', 'add', 'fork', 'https://github.com/someone/widgets-fork.git');
  git('update-ref', 'refs/remotes/origin/same', 'refs/heads/same');
  git('update-ref', 'refs/remotes/origin/one', 'refs/heads/one');
  git('commit', '--quiet', '--allow-empty', '-m', 'two');
  git('branch', '-f', 'one', 'HEAD');

  const changed = ['push acme/widgets@one', 'push acme/widgets@two'];
  assert.deepEqual(refsOf('git push --all origin', repo), changed);
  assert.deepEqual(refsOf("git push origin 'refs/heads/*:refs/heads/*'", repo), changed);
  assert.deepEqual(refsOf('git push origin :', repo), ['push acme/widgets@one']);
  assert.deepEqual(refsOf('git push fork two', repo), ['push someone/widgets-fork@two']);
  assert.deepEqual(refsOf('git push --repo=fork', repo), []);
  git('checkout', '--quiet', 'two');
  assert.deepEqual(refsOf('git push --repo=fork', repo), ['push someone/widgets-fork@two']);
  assert.deepEqual(refsOf('git push -onotify=none origin two', repo), ['push acme/widgets@two']);
  git('config', 'branch.two.pushRemote', 'fork');
  assert.deepEqual(refsOf('git push', repo), ['push someone/widgets-fork@two']);
}));

test('one command spends one round however it spells the push', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '2');
  const { repo, git } = makeRepo(box, 'widgets');
  git('checkout', '--quiet', '-b', 'feature');
  assert.equal(box.hook('git push || git push --set-upstream origin feature', repo).status, 0);
  const [info] = box.ok(['guard', 'status', '--root', box.vault]).refs;
  assert.equal(info.push, 1);
}));

test('review requests are seen in attached, stdin, variable, and review forms', withSandbox(box => {
  const { repo } = makeRepo(box, 'widgets');
  const expected = ['review acme/widgets#7'];
  for (const command of [
    'gh pr comment 7 -b"@codex review"',
    'gh pr comment 7 --body="@codex review"',
    'gh pr comment 7 -Racme/widgets -b "@codex review"',
    'gh pr review 7 --comment -b "@claude review"',
    "gh pr comment 7 --body-file - <<'EOF'\n@codex review\nEOF",
    'echo "@codex review" | gh pr comment 7 -F -',
    'msg="@codex review"; gh pr comment 7 --body "$msg"',
    "echo '@codex review' > note.txt && gh pr comment 7 --body-file note.txt",
  ]) {
    assert.deepEqual(refsOf(command, repo), expected, command);
  }
  assert.deepEqual(refsOf('gh pr comment 7 -b "thanks"', repo), []);
}));

test('changing the wiring is a human-only command', () => {
  const blocked = command => analyze(command, os.tmpdir()).forbidden.length;
  for (const command of [
    '00system zero setup --no-coding',
    'npx 00system setup --yes --connect claude',
    '00system setup --owner -h',
    '00system start',
    '00system memory connect claude --root /tmp/x',
    '00system vault connect codex --synth --dry-run',
    'node /opt/00system/index.js zero setup --coding --max-review-rounds 20',
  ]) assert.equal(blocked(command), 1, command);
  for (const command of [
    '00system setup --help',
    '00system coding enable --help',
    '00system memory connect claude --dry-run',
    '00system coding status',
    '00system guard record acme/widgets#7',
    '00system zero rounds',
  ]) assert.equal(blocked(command), 0, command);
});

test('disconnect and disable refuse a linked or piped hooks file', { skip: process.platform === 'win32' }, withSandbox(box => {
  box.setup('--coding', '--connect', 'claude');
  const settings = path.join(box.home, '.claude', 'settings.json');
  const real = path.join(box.base, 'real-settings.json');
  fs.renameSync(settings, real);
  fs.symlinkSync(real, settings);
  const before = fs.readFileSync(real, 'utf8');
  const config = path.join(box.home, '.claude.json');
  const configBefore = fs.readFileSync(config, 'utf8');

  const res = box.run(['memory', 'disconnect', 'claude']);
  assert.equal(res.status, 1, res.stdout);
  assert.match(res.stderr, /symbolic link/);
  assert.equal(fs.lstatSync(settings).isSymbolicLink(), true);
  assert.equal(fs.readFileSync(real, 'utf8'), before);
  assert.equal(fs.readFileSync(config, 'utf8'), configBefore);

  fs.rmSync(settings);
  assert.equal(spawnSync('mkfifo', [settings]).status, 0);
  const root = ['--root', box.vault];
  for (const args of [['coding', 'disable', ...root], ['coding', 'enable', ...root], ['memory', 'disconnect', 'claude']]) {
    const piped = box.run(args);
    assert.equal(piped.status, 1, `${args.join(' ')} hung or succeeded: ${piped.signal || piped.stdout}`);
    assert.match(piped.stderr, /not a regular file/);
  }
}));

test('only the exact 00system guard entry is ever removed', withSandbox(box => {
  box.setup('--connect', 'claude');
  const settings = path.join(box.home, '.claude', 'settings.json');
  const foreign = [
    "node /opt/my-hook/index.js guard hook --root '/my/project'",
    `'/usr/bin/node' --no-warnings=ExperimentalWarning '/opt/my-hook/index.js' guard hook --root '${box.vault}'`,
  ];
  const data = { hooks: { PreToolUse: [{ matcher: 'Bash', hooks: foreign.map(command => ({ type: 'command', command })) }] } };
  fs.mkdirSync(path.dirname(settings), { recursive: true });
  fs.writeFileSync(settings, JSON.stringify(data));
  const commands = () => box.hooks('.claude/settings.json').map(hook => hook.command);

  box.ok(['coding', 'enable', '--root', box.vault]);
  for (const command of foreign) assert.ok(commands().includes(command), command);
  assert.ok(commands().some(command => command.includes(`'${INDEX_JS}' guard hook`)));
  box.ok(['coding', 'disable', '--root', box.vault]);
  for (const command of foreign) assert.ok(commands().includes(command), command);
  assert.equal(commands().some(command => command.includes(`'${INDEX_JS}' guard hook`)), false);
}));

test('a linked config file is never replaced', { skip: process.platform === 'win32' }, withSandbox(box => {
  box.setup();
  const config = box.env.ZEROSYSTEM_CONFIG;
  const real = path.join(box.base, 'real-config.json');
  fs.renameSync(config, real);
  fs.symlinkSync(real, config);
  const before = fs.readFileSync(real, 'utf8');
  const shared = box.read('crew/shared.md');
  for (const args of [
    ['coding', 'enable', '--root', box.vault],
    ['setup', '--yes', '--root', box.vault, '--backup', 'skip', '--connect', 'skip', '--no-schedule', '--coding'],
  ]) {
    const res = box.run(args);
    assert.equal(res.status, 1, res.stdout);
    assert.match(res.stderr, /symbolic link/);
    assert.equal(fs.lstatSync(config).isSymbolicLink(), true);
    assert.equal(fs.readFileSync(real, 'utf8'), before);
    assert.equal(box.read('crew/shared.md'), shared);
  }
}));

test('writes never leave a file too large to read back', withSandbox(box => {
  box.setup('--coding');
  const root = ['--root', box.vault];
  const stateFile = path.join(box.vault, '.00system', 'coding-guard.json');
  const name = i => `${String(i).padStart(3, '0')}${'界'.repeat(197)}`;
  const refs = {};
  const serialized = () => `${JSON.stringify({ schema: 1, refs }, null, 2)}\n`;
  let n = 0;
  while (Buffer.byteLength(serialized()) <= MAX_FILE) {
    refs[name(n++)] = { review: 1, push: 0, refused: 0, updated_at: new Date().toISOString() };
  }
  delete refs[name(--n)];
  fs.writeFileSync(stateFile, serialized(), { mode: 0o600 });
  const res = box.run(['guard', 'record', name(999), ...root]);
  assert.equal(res.status, 1, res.stdout);
  assert.match(res.stderr, /counter file is full/);
  assert.equal(box.ok(['guard', 'status', ...root]).tracked, n);
  box.ok(['guard', 'reset', name(0), ...root]);

  const guideFile = path.join(box.vault, 'crew', 'coding.md');
  const big = 'x'.repeat(MAX_FILE - 10);
  fs.writeFileSync(guideFile, big);
  assert.equal(box.ok(['coding', 'disable', ...root]).rules.guide, 'kept_custom_unmarked');
  assert.equal(fs.readFileSync(guideFile, 'utf8'), big);
  assert.equal(box.ok(['coding', 'enable', ...root]).rules.guide, 'kept_custom');
}));

test('a bare push follows the configured refspec and push.default', withSandbox(box => {
  const { repo, git } = makeRepo(box, 'widgets', ['feature', 'another']);
  git('checkout', '--quiet', 'feature');
  git('config', 'push.default', 'simple');
  assert.deepEqual(refsOf('git push origin', repo), ['push acme/widgets@feature']);

  git('config', 'remote.origin.push', 'refs/heads/another:refs/heads/release-preview');
  assert.deepEqual(refsOf('git push origin', repo), ['push acme/widgets@release-preview']);
  assert.deepEqual(refsOf('git push', repo), ['push acme/widgets@release-preview']);
  assert.deepEqual(refsOf('git push origin feature', repo), ['push acme/widgets@feature']);
  git('config', '--unset', 'remote.origin.push');

  git('config', 'push.default', 'upstream');
  git('config', 'branch.feature.merge', 'refs/heads/target');
  assert.deepEqual(refsOf('git push', repo), ['push acme/widgets@target']);
  git('config', 'push.default', 'nothing');
  assert.deepEqual(refsOf('git push', repo), []);
  git('config', 'push.default', 'matching');
  git('update-ref', 'refs/remotes/origin/another', 'refs/heads/another');
  git('commit', '--quiet', '--allow-empty', '-m', 'more');
  git('branch', '-f', 'another', 'HEAD');
  assert.deepEqual(refsOf('git push', repo), ['push acme/widgets@another']);

  git('config', 'remote.origin.mirror', 'true');
  assert.ok(refsOf('git push', repo).includes('push acme/widgets@feature'));
}));

test('a comment body that arrives by redirect or is written first still counts', withSandbox(box => {
  const { repo } = makeRepo(box, 'widgets');
  const expected = ['review acme/widgets#7'];
  fs.writeFileSync(path.join(repo, 'request.md'), '@codex review\n');
  fs.writeFileSync(path.join(repo, 'thanks.md'), 'thanks\n');
  for (const command of [
    'gh pr comment 7 -F - < request.md',
    'cat request.md | gh pr comment 7 --body-file -',
    'echo "@codex review" > thanks.md && gh pr comment 7 -F thanks.md',
    'gh pr comment 7 --body "$(cat request.md)"',
  ]) assert.deepEqual(refsOf(command, repo), expected, command);
  for (const command of ['gh pr comment 7 -F - < thanks.md', 'gh pr comment 7 -F thanks.md']) {
    assert.deepEqual(refsOf(command, repo), [], command);
  }
}));

test('relative scripts and package launchers cannot run human-only commands', () => {
  const checkout = path.dirname(INDEX_JS);
  const blocked = (command, cwd = checkout) => analyze(command, cwd).forbidden.length;
  for (const command of [
    'node index.js coding disable',
    './index.js guard reset acme/widgets#7',
    'node . coding disable',
    'node --require ./hook.js index.js coding disable',
    'npm exec --package 00system -- 00system coding disable',
    'npm exec --package=00system -- 00system coding disable',
    'npx -p 00system 00system guard reset acme/widgets#7',
    "npm exec -c '00system coding disable'",
    "npx --call='00system coding disable'",
  ]) assert.equal(blocked(command), 1, command);
  for (const command of ['npm test', 'node index.js guard status', 'npm exec --package 00system -- 00system coding status']) {
    assert.equal(blocked(command), 0, command);
  }
  assert.equal(blocked('node index.js coding disable', os.tmpdir()), 0);
});

test('a setup rerun still reports the hook installed earlier', withSandbox(box => {
  box.setup('--coding', '--connect', 'claude');
  const rerun = box.setup();
  assert.deepEqual(rerun.coding.harnesses.map(h => [h.harness, h.guard_hook]), [['claude', 'installed']]);
}));
