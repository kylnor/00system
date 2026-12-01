'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { spawnSync } = require('node:child_process');

const { parseMaxRounds } = require('../lib/coding/settings');
const { splitCommands, analyze } = require('../lib/coding/hook');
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
