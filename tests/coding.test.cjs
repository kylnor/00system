'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { PassThrough } = require('node:stream');
const { spawnSync } = require('node:child_process');

const { parseMaxRounds } = require('../lib/coding/settings');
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
  return { base, home, vault, env, run, ok, setup, read, exists, hooks, cleanup: () => fs.rmSync(base, { recursive: true, force: true }) };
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

test('guardrails are rules-only on every harness and say so', withSandbox(box => {
  const summary = box.setup('--coding', '--connect', 'claude,codex,antigravity');
  assert.equal(summary.state, 'completed');
  assert.equal(summary.coding.enforcement, 'rules-only');
  assert.match(summary.coding.note, /including Claude Code, Codex, and Antigravity/);
  for (const file of ['.claude/settings.json', '.codex/hooks.json']) {
    assert.deepEqual(box.hooks(file).filter(h => h.event === 'PreToolUse' || h.command.includes(' guard ')), [], file);
  }
  const status = box.ok(['coding', 'status', '--root', box.vault]);
  assert.equal(status.enforcement, 'rules-only');
  assert.match(status.note, /nothing intercepts a push or a review/);
  assert.equal(box.run(['guard', 'hook', '--root', box.vault], '{}').status, 1);
  assert.match(box.run(['guard', 'check', 'a/b@c', '--kind', 'push', '--root', box.vault]).stderr, /Unknown option/);

  // The agent is the one who has to count, so the rules must tell it to.
  for (const file of ['crew/shared.md', 'crew/coding.md']) {
    const text = box.read(file).replace(/\s+/g, ' ');
    assert.match(text, /guard record/, file);
    assert.match(text, /--kind review/, file);
    assert.match(text, /--kind push/, file);
  }
}));

test('the cap stays with the vault when another 00system config points at it', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '1');
  const root = ['--root', box.vault];
  const ref = 'acme/widgets@feature';
  box.ok(['guard', 'record', ref, ...root]);

  box.env.ZEROSYSTEM_CONFIG = path.join(box.base, 'other-config', 'config.json');
  assert.equal(box.run(['guard', 'record', ref, ...root]).status, 2);
  assert.equal(box.ok(['guard', 'status', ...root]).refs[0].max_review_rounds, 1);
  assert.equal(box.ok(['coding', 'enable', ...root]).max_review_rounds, 1);

  const stateFile = path.join(box.vault, '.00system', 'coding-guard.json');
  for (const bad of [0, 21, '5', null]) {
    fs.writeFileSync(stateFile, JSON.stringify({ schema: 1, max_review_rounds: bad, refs: {} }), { mode: 0o600 });
    assert.match(box.run(['guard', 'status', ...root]).stderr, /damaged/, String(bad));
  }
}));

test('a lowered cap refuses both kinds, not only the one already over', withSandbox(box => {
  box.setup('--coding', '--max-review-rounds', '5');
  const root = ['--root', box.vault];
  const ref = 'acme/widgets@feature';
  for (let i = 0; i < 3; i += 1) box.ok(['guard', 'record', ref, ...root]);
  box.ok(['coding', 'enable', '--max-review-rounds', '2', ...root]);

  assert.equal(box.run(['guard', 'check', ref, ...root]).status, 2);
  assert.equal(box.run(['guard', 'record', ref, '--kind', 'push', ...root]).status, 2);
  assert.equal(box.run(['guard', 'record', ref, '--kind', 'review', ...root]).status, 2);
}));

test('disable leaves the blank lines around the block alone', withSandbox(box => {
  box.setup();
  const root = ['--root', box.vault];
  const sharedFile = path.join(box.vault, 'crew', 'shared.md');
  fs.writeFileSync(sharedFile, '# Personal\n');
  box.ok(['coding', 'enable', ...root]);
  const enabled = box.read('crew/shared.md');
  fs.writeFileSync(sharedFile, `${enabled}\n# More personal\n`);
  box.ok(['coding', 'disable', ...root]);
  assert.equal(box.read('crew/shared.md'), '# Personal\n\n\n# More personal\n');
}));
