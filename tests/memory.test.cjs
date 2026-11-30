'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync, spawn } = require('node:child_process');
const TOML = require('smol-toml');

const { initialize, openRoot } = require('../lib/vault/files');
const { createVault, checkVault, recentEvents, pinIdentities, promote } = require('../lib/vault/store');
const { acceptLocalCapture } = require('../lib/vault/capture');
const { approveLocal } = require('../lib/vault/review');
const { connectHarness, disconnectHarness } = require('../lib/vault/connect');
const { backupVault, restoreVault } = require('../lib/vault/backup');
const { input: mcpInput } = require('../lib/vault/cli');
const { checked, hash } = require('../lib/vault/schema');
const { resolveVaultRoot } = require('../lib/config');

const INDEX_JS = path.resolve(__dirname, '..', 'index.js');

function tempDir(prefix = '00system-test-') {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  fs.chmodSync(dir, 0o700);
  return dir;
}

// Vault-default tests run the CLI under a temp HOME and XDG_CONFIG_HOME so nothing touches the real home.
function vaultHome(base, name) {
  const home = path.join(base, name);
  fs.mkdirSync(home, { recursive: true, mode: 0o700 });
  return {
    home,
    cfg: path.join(home, 'xdg', '00system', 'config.json'),
    legacy: path.join(home, '.00system', 'memory'),
    fresh: path.join(home, '00system-vault'),
    run(args, extraEnv = {}) {
      const env = { ...process.env, HOME: home, XDG_CONFIG_HOME: path.join(home, 'xdg'), ...extraEnv };
      for (const key of ['ZEROSYSTEM_CONFIG', '00SYSTEM_CONFIG', 'ZEROSYSTEM_VAULT', '00SYSTEM_VAULT']) {
        if (!(key in extraEnv)) delete env[key];
      }
      return spawnSync(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX_JS, ...args], { encoding: 'utf8', env, cwd: home });
    },
  };
}

test('vault default: init and setup share one helper, fresh init lands on ~/00system-vault', () => {
  const { defaultVaultRoot, defaultInitRoot } = require('../lib/config');
  const { defaultInteractiveVaultRoot } = require('../lib/zero/setup');
  const base = tempDir();
  try {
    const someHome = path.join(base, 'any-home');
    assert.equal(defaultVaultRoot(someHome), path.join(someHome, '00system-vault'));
    assert.equal(defaultInteractiveVaultRoot(someHome), defaultVaultRoot(someHome));
    assert.equal(defaultInitRoot, defaultVaultRoot);

    const h = vaultHome(base, 'fresh-home');
    const fresh = h.run(['init']);
    assert.equal(fresh.status, 0, fresh.stderr);
    assert.equal(JSON.parse(fresh.stdout).root, h.fresh);
    assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, h.fresh);
    assert.equal(fs.existsSync(h.legacy), false);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: bare init uses a custom saved root, never either default', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'custom-home');
    const custom = path.join(h.home, 'my-custom-vault');
    fs.mkdirSync(custom, { mode: 0o700 });
    fs.mkdirSync(path.dirname(h.cfg), { recursive: true, mode: 0o700 });
    fs.writeFileSync(h.cfg, JSON.stringify({ vault: custom }) + '\n', { mode: 0o600 });
    const written = fs.readFileSync(h.cfg);

    const first = h.run(['init']);
    assert.equal(first.status, 0, first.stderr);
    assert.equal(JSON.parse(first.stdout).root, custom);
    assert.equal(JSON.parse(first.stdout).config, null);
    assert.deepEqual(fs.readFileSync(h.cfg), written);
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(fs.existsSync(h.legacy), false);

    // A rerun refuses the populated saved vault and leaves config untouched.
    const before = fs.readFileSync(h.cfg);
    const rerun = h.run(['init']);
    assert.equal(rerun.status, 1);
    assert.match(rerun.stderr, /Initialize an empty vault root/);
    assert.deepEqual(fs.readFileSync(h.cfg), before);
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(fs.existsSync(h.legacy), false);

    const health = h.run(['memory', 'health']);
    assert.equal(health.status, 0, health.stderr);
    assert.equal(JSON.parse(health.stdout).state, 'ready');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: an env var root is used for the run but never saved over a valid saved root', () => {
  const base = tempDir();
  try {
    for (const envKey of ['ZEROSYSTEM_VAULT', '00SYSTEM_VAULT']) {
      const h = vaultHome(base, `env-${envKey}`);
      const saved = path.join(h.home, 'saved-vault');
      const fromEnv = path.join(h.home, 'env-vault');
      const setup = h.run(['init', '--root', saved]);
      assert.equal(setup.status, 0, setup.stderr);
      const before = fs.readFileSync(h.cfg);

      const run = h.run(['init'], { [envKey]: fromEnv });
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, fromEnv);
      assert.equal(JSON.parse(run.stdout).config, null);
      assert.deepEqual(fs.readFileSync(h.cfg), before);
      assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, saved);

      // With the env var gone, Memory and Zero still point at the saved vault.
      const health = h.run(['memory', 'health']);
      assert.equal(health.status, 0, health.stderr);
      assert.equal(JSON.parse(health.stdout).state, 'ready');
      const zero = h.run(['zero']);
      assert.equal(zero.status, 0, zero.stderr);
      assert.equal(JSON.parse(zero.stdout).root, saved);
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: an explicit --root is saved even when an env var and a saved root exist', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'explicit-home');
    const saved = path.join(h.home, 'saved-vault');
    const explicit = path.join(h.home, 'explicit-vault');
    assert.equal(h.run(['init', '--root', saved]).status, 0);
    const run = h.run(['init', '--root', explicit], { ZEROSYSTEM_VAULT: path.join(h.home, 'env-vault') });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, explicit);
    assert.equal(fs.existsSync(path.join(h.home, 'env-vault')), false);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: a malformed config makes bare init refuse and leaves the file byte-identical', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'malformed-home');
    const custom = path.join(h.home, 'my-custom-vault');
    assert.equal(h.run(['init', '--root', custom]).status, 0);
    fs.writeFileSync(h.cfg, '{"vault":' + JSON.stringify(custom) + ',');
    const before = fs.readFileSync(h.cfg);

    for (const extraEnv of [{}, { ZEROSYSTEM_VAULT: path.join(h.home, 'env-vault') }]) {
      const run = h.run(['init'], extraEnv);
      assert.equal(run.status, 1, run.stdout);
      assert.ok(run.stderr.includes(h.cfg), run.stderr);
      assert.match(run.stderr, /--root/);
      assert.deepEqual(fs.readFileSync(h.cfg), before);
    }
    assert.equal(fs.existsSync(path.join(h.home, 'env-vault')), false);
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(fs.existsSync(h.legacy), false);
    assert.deepEqual(fs.readdirSync(path.dirname(h.cfg)), ['config.json']);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: missing config plus a populated 0.1.0 vault never creates ~/00system-vault', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'legacy-home');
    assert.equal(h.run(['init', '--root', h.legacy]).status, 0);
    fs.rmSync(h.cfg);

    const run = h.run(['init']);
    assert.equal(run.status, 1, run.stdout);
    assert.ok(run.stderr.includes(h.legacy), run.stderr);
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(fs.existsSync(h.cfg), false);
    assert.ok(fs.existsSync(path.join(h.legacy, 'vault.json')));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault default: with no saved vault the setup wizard proposes the 0.1.0 vault path', () => {
  const { defaultVaultRoot } = require('../lib/config');
  const { defaultInteractiveVaultRoot } = require('../lib/zero/setup');
  const base = tempDir();
  try {
    const h = vaultHome(base, 'wizard-home');
    assert.equal(h.run(['init', '--root', h.legacy]).status, 0);
    fs.rmSync(h.cfg);
    assert.equal(defaultVaultRoot(h.home), h.fresh);
    assert.equal(defaultInteractiveVaultRoot(h.home), h.fresh);

    const run = h.run(['setup', '--yes', '--json', '--no-schedule', '--connect', 'skip']);
    assert.equal(run.status, 0, run.stderr);
    const result = JSON.parse(run.stdout);
    assert.equal(result.root, h.legacy);
    assert.equal(result.already_initialized, true);
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, h.legacy);

    // defaultVaultRoot() never guesses: it is ~/00system-vault whatever sits at the legacy path.
    const emptyHome = path.join(base, 'empty-legacy');
    fs.mkdirSync(path.join(emptyHome, '.00system', 'memory'), { recursive: true });
    assert.equal(defaultVaultRoot(emptyHome), path.join(emptyHome, '00system-vault'));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

// Bare `init` decision table (lib/vault/cli.js). Each row builds a fresh temp HOME and XDG_CONFIG_HOME.
const SETUP_YES = ['setup', '--yes', '--json', '--no-schedule', '--connect', 'skip'];
const IS_ROOT = typeof process.getuid === 'function' && process.getuid() === 0;

function configState(h) {
  let stat;
  try {
    stat = fs.lstatSync(h.cfg);
  } catch {
    return { exists: false };
  }
  if (stat.isSymbolicLink()) {
    const target = path.resolve(path.dirname(h.cfg), fs.readlinkSync(h.cfg));
    return { exists: true, link: fs.readlinkSync(h.cfg), bytes: fs.existsSync(target) ? fs.readFileSync(target).toString('base64') : null };
  }
  return { exists: true, link: null, bytes: fs.readFileSync(h.cfg).toString('base64') };
}

function seedLegacy(h) {
  const seeded = h.run(['init', '--root', h.legacy, '--no-save-config']);
  assert.equal(seeded.status, 0, seeded.stderr);
}

function expectRefusal(h, run, before, ...needles) {
  assert.equal(run.status, 1, run.stdout);
  assert.equal(run.stdout, '');
  for (const needle of needles) assert.ok(run.stderr.includes(needle), `missing ${needle} in: ${run.stderr}`);
  assert.deepEqual(configState(h), before);
}

const INIT_TABLE = [
  {
    id: 'R1', name: 'malformed config refuses even with an env var and a legacy vault',
    arrange(h) {
      seedLegacy(h);
      fs.mkdirSync(path.dirname(h.cfg), { recursive: true });
      fs.writeFileSync(h.cfg, '{"vault":');
    },
    env: h => ({ ZEROSYSTEM_VAULT: path.join(h.home, 'env-vault') }),
    check(h, run, before) {
      expectRefusal(h, run, before, h.cfg, '--root');
      assert.equal(fs.existsSync(path.join(h.home, 'env-vault')), false);
      assert.equal(fs.existsSync(h.fresh), false);
      assert.deepEqual(fs.readdirSync(path.dirname(h.cfg)), ['config.json']);
    },
  },
  ...['ZEROSYSTEM_VAULT', '00SYSTEM_VAULT'].map(key => ({
    id: `R2-${key}`, name: 'saved vault plus env var initializes the env path and never saves',
    arrange(h) {
      seedLegacy(h);
      assert.equal(h.run(['init', '--root', path.join(h.home, 'custom')]).status, 0);
    },
    env: h => ({ [key]: path.join(h.home, 'env-vault') }),
    check(h, run, before) {
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, path.join(h.home, 'env-vault'));
      assert.equal(JSON.parse(run.stdout).config, null);
      assert.deepEqual(configState(h), before);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  })),
  {
    id: 'R3-offline', name: 'saved vault missing from disk refuses and a symlinked config survives byte-identical',
    arrange(h) {
      seedLegacy(h);
      const custom = path.join(h.home, 'custom');
      assert.equal(h.run(['init', '--root', custom]).status, 0);
      fs.renameSync(custom, path.join(h.home, 'offline-custom'));
      const linked = h.cfg + '.linked';
      fs.renameSync(h.cfg, linked);
      fs.symlinkSync(linked, h.cfg);
    },
    check(h, run, before) {
      const custom = path.join(h.home, 'custom');
      expectRefusal(h, run, before, custom, 'not found', 'unmounted', `--root ${custom}`);
      assert.ok(fs.lstatSync(h.cfg).isSymbolicLink());
      assert.equal(fs.existsSync(custom), false);
      assert.equal(fs.existsSync(h.fresh), false);
      assert.ok(fs.existsSync(path.join(h.home, 'offline-custom', 'vault.json')));
    },
  },
  {
    id: 'R3-present', name: 'saved vault on disk and empty is initialized without rewriting config',
    arrange(h) {
      const custom = path.join(h.home, 'custom');
      fs.mkdirSync(custom);
      fs.mkdirSync(path.dirname(h.cfg), { recursive: true });
      fs.writeFileSync(h.cfg, JSON.stringify({ vault: custom, backupDir: '/fixture/snapshot' }));
    },
    check(h, run, before) {
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, path.join(h.home, 'custom'));
      assert.equal(JSON.parse(run.stdout).config, null);
      assert.deepEqual(configState(h), before);
    },
  },
  {
    id: 'R4-populated', name: 'no config plus a populated legacy vault refuses and names both choices',
    arrange: seedLegacy,
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy, `setup --root ${h.legacy}`, '--root <path>');
      assert.equal(fs.existsSync(h.fresh), false);
      // The offered "keep" command works and points config at the 0.1.0 vault.
      const keep = h.run([...SETUP_YES, '--root', h.legacy]);
      assert.equal(keep.status, 0, keep.stderr);
      assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, h.legacy);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  },
  {
    id: 'R4-empty-new-dir', name: 'an empty ~/00system-vault beside a legacy vault still refuses',
    arrange(h) {
      seedLegacy(h);
      fs.mkdirSync(h.fresh);
    },
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy);
      assert.deepEqual(fs.readdirSync(h.fresh), []);
    },
  },
  {
    id: 'R4-unreadable', name: 'an unreadable legacy directory refuses', skip: IS_ROOT && 'chmod 000 is not enforced for root',
    arrange(h) {
      seedLegacy(h);
      fs.chmodSync(h.legacy, 0o000);
    },
    cleanup(h) {
      fs.chmodSync(h.legacy, 0o700);
    },
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  },
  ...['ZEROSYSTEM_VAULT', '00SYSTEM_VAULT'].map(key => ({
    id: `R4-env-${key}`, name: 'an env var plus a legacy vault and no config refuses',
    arrange: seedLegacy,
    env: h => ({ [key]: path.join(h.home, 'env-vault') }),
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy);
      assert.equal(fs.existsSync(path.join(h.home, 'env-vault')), false);
    },
  })),
  {
    id: 'R4-no-vault-field', name: 'a valid config without a vault plus an empty legacy dir refuses',
    arrange(h) {
      fs.mkdirSync(h.legacy, { recursive: true });
      fs.mkdirSync(path.dirname(h.cfg), { recursive: true });
      fs.writeFileSync(h.cfg, '{"backupDir":"/fixture/snapshot"}\n');
    },
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy);
      assert.deepEqual(fs.readdirSync(h.legacy), []);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  },
  {
    id: 'R4-dangling-link', name: 'a dangling legacy symlink refuses',
    arrange(h) {
      fs.mkdirSync(path.dirname(h.legacy), { recursive: true });
      fs.symlinkSync(path.join(h.home, 'gone'), h.legacy);
    },
    check(h, run, before) {
      expectRefusal(h, run, before, h.legacy);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  },
  ...['ZEROSYSTEM_VAULT', '00SYSTEM_VAULT'].map(key => ({
    id: `R5-${key}`, name: 'no saved vault, no legacy, env var initializes the env path and saves nothing',
    env: h => ({ [key]: path.join(h.home, 'env-vault') }),
    check(h, run, before) {
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, path.join(h.home, 'env-vault'));
      assert.equal(JSON.parse(run.stdout).config, null);
      assert.deepEqual(configState(h), before);
      assert.equal(fs.existsSync(h.fresh), false);
    },
  })),
  {
    id: 'R6', name: 'fresh install initializes ~/00system-vault and saves it',
    check(h, run) {
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, h.fresh);
      assert.equal(JSON.parse(fs.readFileSync(h.cfg, 'utf8')).vault, h.fresh);
      assert.equal(fs.existsSync(h.legacy), false);
    },
  },
  {
    id: 'R6-no-save', name: '--no-save-config wins on a fresh install',
    args: ['init', '--no-save-config'],
    check(h, run, before) {
      assert.equal(run.status, 0, run.stderr);
      assert.equal(JSON.parse(run.stdout).root, h.fresh);
      assert.deepEqual(configState(h), before);
    },
  },
];

for (const row of INIT_TABLE) {
  test(`vault table ${row.id}: ${row.name}`, { skip: row.skip || false }, () => {
    const base = tempDir();
    const h = vaultHome(base, 'home');
    try {
      if (row.arrange) row.arrange(h);
      const before = configState(h);
      let run;
      try {
        run = h.run(row.args || ['init'], row.env ? row.env(h) : {});
      } finally {
        if (row.cleanup) row.cleanup(h);
      }
      row.check(h, run, before);
    } finally {
      fs.rmSync(base, { recursive: true, force: true });
    }
  });
}

test('vault table setup: malformed config makes setup --yes refuse and leaves the file byte-identical', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'home');
    seedLegacy(h);
    assert.equal(h.run(['init', '--root', path.join(h.home, 'custom')]).status, 0);
    fs.writeFileSync(h.cfg, '{"vault":');
    const before = configState(h);
    for (const extraEnv of [{}, { ZEROSYSTEM_VAULT: path.join(h.home, 'env-vault') }]) {
      const run = h.run(SETUP_YES, extraEnv);
      assert.equal(run.status, 1, run.stdout);
      assert.ok(run.stderr.includes(h.cfg), run.stderr);
      assert.deepEqual(configState(h), before);
    }
    assert.equal(fs.existsSync(h.fresh), false);
    assert.equal(fs.existsSync(path.join(h.home, 'env-vault')), false);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault table setup: an env var root is never saved over a valid saved root', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'home');
    assert.equal(h.run(['init', '--root', path.join(h.home, 'custom')]).status, 0);
    const before = configState(h);
    const run = h.run(SETUP_YES, { ZEROSYSTEM_VAULT: path.join(h.home, 'env-vault') });
    assert.equal(run.status, 0, run.stderr);
    assert.equal(JSON.parse(run.stdout).root, path.join(h.home, 'env-vault'));
    assert.deepEqual(configState(h), before);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('vault table setup: a saved vault missing from disk refuses instead of creating a shadow vault', () => {
  const base = tempDir();
  try {
    const h = vaultHome(base, 'home');
    const custom = path.join(h.home, 'custom');
    assert.equal(h.run(['init', '--root', custom]).status, 0);
    fs.renameSync(custom, path.join(h.home, 'offline-custom'));
    const before = configState(h);
    const run = h.run(SETUP_YES);
    assert.equal(run.status, 1, run.stdout);
    assert.ok(run.stderr.includes(custom) && /not found/.test(run.stderr), run.stderr);
    assert.deepEqual(configState(h), before);
    assert.equal(fs.existsSync(custom), false);
    assert.equal(fs.existsSync(h.fresh), false);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('saveConfig writes through a symlinked config and keeps the link', () => {
  const { saveConfig } = require('../lib/config');
  const base = tempDir();
  const prev = process.env.ZEROSYSTEM_CONFIG;
  try {
    const real = path.join(base, 'real', 'config.json');
    fs.mkdirSync(path.dirname(real));
    fs.writeFileSync(real, '{"backupDir":"/b"}\n');
    const link = path.join(base, 'link.json');
    fs.symlinkSync(real, link);
    process.env.ZEROSYSTEM_CONFIG = link;
    saveConfig({ vault: '/v' });
    assert.ok(fs.lstatSync(link).isSymbolicLink());
    assert.deepEqual(JSON.parse(fs.readFileSync(real, 'utf8')), { backupDir: '/b', vault: '/v' });
    assert.deepEqual(fs.readdirSync(path.dirname(real)), ['config.json']);
  } finally {
    if (prev === undefined) delete process.env.ZEROSYSTEM_CONFIG;
    else process.env.ZEROSYSTEM_CONFIG = prev;
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('init scaffolds vault, .gitignore, shared.md, worker caller, and persists default config', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const cfgFile = path.join(base, 'config.json');
  const prevCfg = process.env['ZEROSYSTEM_CONFIG'];
  const prevVault = process.env['ZEROSYSTEM_VAULT'];
  delete process.env['ZEROSYSTEM_VAULT'];
  process.env['ZEROSYSTEM_CONFIG'] = cfgFile;

  try {
    const res = initialize(vaultRoot, { synth: 'rowan', owner: 'owner' });
    assert.equal(res.state, 'initialized');
    assert.equal(res.mode, 'local');
    assert.equal(resolveVaultRoot(), vaultRoot);

    assert.ok(fs.existsSync(path.join(vaultRoot, '.gitignore')));
    assert.match(fs.readFileSync(path.join(vaultRoot, '.gitignore'), 'utf8'), /\.00system\//);
    assert.ok(fs.existsSync(path.join(vaultRoot, 'crew/shared.md')));
    assert.ok(fs.existsSync(path.join(vaultRoot, 'crew/rowan/soul.md')));
    assert.ok(fs.existsSync(path.join(vaultRoot, 'crew/rowan/voice.md')));

    const health = checkVault(vaultRoot, false);
    assert.equal(health.state, 'ready');
    assert.equal(health.quarantine.length, 0);
  } finally {
    if (prevCfg === undefined) delete process.env['ZEROSYSTEM_CONFIG'];
    else process.env['ZEROSYSTEM_CONFIG'] = prevCfg;
    if (prevVault !== undefined) process.env['ZEROSYSTEM_VAULT'] = prevVault;
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('orient loads live shared.md + synth identity without pinning, skips persona for worker, supports opt-in pin', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'oracle', owner: 'owner', saveConfig: false });

    const oracle = createVault(vaultRoot, 'oracle');
    const o1 = oracle.orient();
    assert.equal(o1.worker, false);
    assert.deepEqual(o1.trusted.map(t => t.path), ['crew/shared.md', 'crew/oracle/soul.md', 'crew/oracle/voice.md']);
    assert.equal(o1.trusted[0].pinned, false);

    // Editing soul.md works live with zero rehash friction in local mode.
    fs.writeFileSync(path.join(vaultRoot, 'crew/oracle/soul.md'), '# Updated Soul\n\nDirect and sharp.\n');
    const o2 = oracle.orient();
    assert.match(o2.trusted[1].text, /Updated Soul/);
    assert.notEqual(o2.trusted[1].version, o1.trusted[1].version);

    // Worker loads ONLY crew/shared.md, skipping soul.md & voice.md.
    const worker = createVault(vaultRoot, 'worker');
    const w1 = worker.orient();
    assert.equal(w1.worker, true);
    assert.deepEqual(w1.trusted.map(t => t.path), ['crew/shared.md']);

    // Opt-in pin detects unexpected edits; pin --clear restores live edits.
    pinIdentities(vaultRoot, { clear: false });
    fs.writeFileSync(path.join(vaultRoot, 'crew/oracle/soul.md'), '# Tampered Soul\n');
    assert.throws(() => oracle.orient(), /does not match its pinned version/);

    pinIdentities(vaultRoot, { clear: true });
    const o3 = oracle.orient();
    assert.match(o3.trusted[1].text, /Tampered Soul/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('recall_log rejects spoofed provenance fields, stamps mcp_recall_log/unattested_local, shards YYYY/MM', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    const vault = createVault(vaultRoot, 'rowan');

    // Schema must reject any attempt by a model to spoof provenance fields.
    assert.throws(() => checked(mcpInput.recall_log, {
      key: 'spoof-1',
      kind: 'note',
      title: 'Attempted spoof',
      body: 'Trying to forge trust tier.',
      trust_tier: 'ed25519_attested',
    }, 'Invalid'), /Invalid/);

    assert.throws(() => checked(mcpInput.recall_log, {
      key: 'spoof-2',
      kind: 'note',
      title: 'Attempted channel spoof',
      body: 'Trying to forge source channel.',
      source_channel: 'owner_cli',
    }, 'Invalid'), /Invalid/);

    const logged = vault.log({
      key: 'note-alpha',
      kind: 'note',
      title: 'Architecture note on WAL locking',
      body: 'SQLite WAL mode plus busy_timeout prevents lock contention across harnesses.',
      event_at: '2026-11-29T12:00:00Z',
    });
    assert.equal(logged.state, 'committed');
    assert.equal(logged.source_channel, 'mcp_recall_log');
    assert.equal(logged.trust_tier, 'unattested_local');
    assert.match(logged.path, /^sources\/events\/2026\/11\/e-/);

    // Retry with identical key + body is idempotent.
    const retry = vault.log({
      key: 'note-alpha',
      kind: 'note',
      title: 'Architecture note on WAL locking',
      body: 'SQLite WAL mode plus busy_timeout prevents lock contention across harnesses.',
      event_at: '2026-11-29T12:00:00Z',
    });
    assert.equal(retry.state, 'already_committed');
    assert.equal(retry.version, logged.version);

    // Search finds the sharded record; read works with and without explicit version.
    const found = vault.search({ query: 'WAL locking' });
    assert.equal(found.state, 'matched');
    assert.equal(found.results[0].id, logged.id);

    const readPinned = vault.read({ id: logged.id, version: logged.version });
    assert.match(readPinned.quote, /busy_timeout/);
    const readCurrent = vault.read({ id: logged.id });
    assert.equal(readCurrent.version, logged.version);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('paired-turn local capture stages in_flight, finalizes in place, drops subagents and trivial acks', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });

    // 1. Subagent / worker drop at the door.
    const workerSkip = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'UserPromptSubmit', session_id: 's1', prompt: 'Subagent task' },
      env: { 'ZEROSYSTEM_WORKER': '1' },
    });
    assert.equal(workerSkip.state, 'skipped');
    assert.equal(workerSkip.reason, 'worker_or_subagent');

    const subagentSkip = acceptLocalCapture(vaultRoot, {
      harness: 'claude',
      caller: 'oracle',
      payload: { hook_event_name: 'Stop', session_id: 's1', subagent_id: 'sub-1', last_assistant_message: 'done' },
      env: {},
    });
    assert.equal(subagentSkip.state, 'skipped');

    // 2. Real turn pair: UserPromptSubmit -> in_flight, Stop -> complete in SAME file.
    const staged = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-real-1',
        prompt: 'Check why codex failed on config reload in lib/vault/connect.js',
        event_at: '2026-11-29T12:10:00Z',
      },
      env: {},
    });
    assert.equal(staged.state, 'staged');
    assert.equal(staged.status, 'in_flight');
    assert.match(staged.path, /^sources\/events\/2026\/11\/codex-/);

    const completed = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-real-1',
        last_assistant_message: 'Fixed surgical TOML edits in lib/vault/connect.js using smol-toml so T3 overrides stay valid.',
        event_at: '2026-11-29T12:10:30Z',
      },
      env: {},
    });
    assert.equal(completed.state, 'committed');
    assert.equal(completed.id, staged.id);
    assert.equal(completed.path, staged.path);
    assert.equal(completed.status, 'complete');

    // Re-fired Stop updates same file in place.
    const updated = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-real-1',
        last_assistant_message: 'Updated final reply: surgical TOML edit verified with smol-toml.',
        event_at: '2026-11-29T12:10:45Z',
      },
      env: {},
    });
    assert.equal(updated.state, 'updated');
    assert.equal(updated.path, staged.path);

    const fileContent = fs.readFileSync(path.join(vaultRoot, staged.path), 'utf8');
    assert.match(fileContent, /## User/);
    assert.match(fileContent, /## Assistant \(rowan\)/);
    assert.match(fileContent, /Updated final reply/);

    // 3. Trivial ack pair ("ok" + "Sounds good!") is removed from sources/events/ after Stop.
    const trivialStage = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'UserPromptSubmit', session_id: 'sess-real-1', prompt: 'ok thanks' },
      env: {},
    });
    assert.ok(fs.existsSync(path.join(vaultRoot, trivialStage.path)));
    const trivialStop = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'Stop', session_id: 'sess-real-1', last_assistant_message: 'You are welcome!' },
      env: {},
    });
    assert.equal(trivialStop.state, 'filtered_trivial');
    assert.equal(fs.existsSync(path.join(vaultRoot, trivialStage.path)), false);

    // Rolling scratchpad still captured it for immediate handoff.
    const scratch = fs.readFileSync(path.join(vaultRoot, 'sources/sessions/codex-latest.md'), 'utf8');
    assert.match(scratch, /ok thanks/);

    // 4. Short prompt with high-signal reply ("ship it" + long summary) is KEPT!
    const shipStage = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'UserPromptSubmit', session_id: 'sess-real-1', prompt: 'ship it' },
      env: {},
    });
    const shipStop = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-real-1',
        last_assistant_message: 'Merged PR #42 and verified staging health after deploy.',
      },
      env: {},
    });
    assert.equal(shipStop.state, 'committed');
    assert.ok(fs.existsSync(path.join(vaultRoot, shipStage.path)));

    // 5. recentEvents returns the 2 non-trivial turns cleanly.
    const rec = recentEvents(vaultRoot, { limit: 10 });
    assert.equal(rec.count, 2);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('approveLocal promotes drafts to atlas/ with append-only revision history and deterministic orient truncation', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'oracle', owner: 'owner', saveConfig: false });
    const draftFile = path.join(base, 'ruling-1.md');
    fs.writeFileSync(draftFile, '# Use SQLite WAL mode\n\nAll vault connections enforce WAL and 5000ms busy timeout.\n');

    const v1 = approveLocal(vaultRoot, draftFile, {
      id: 'sqlite-wal',
      kind: 'decision',
      rationale: 'Prevents SQLITE_BUSY across concurrent harnesses.',
    });
    assert.equal(v1.state, 'approved');
    assert.equal(v1.path, 'atlas/decisions/sqlite-wal.md');
    assert.equal(v1.trust_tier, 'owner_cli');
    assert.equal(v1.source_channel, 'cli_manual');

    // Approve revision 2 of the same decision -> append-only chain preserves v1 readable by version.
    fs.writeFileSync(draftFile, '# Use SQLite WAL mode\n\nAll vault connections enforce WAL, 5000ms busy timeout, and BEGIN IMMEDIATE.\n');
    const v2 = approveLocal(vaultRoot, draftFile, {
      id: 'sqlite-wal',
      kind: 'decision',
      rationale: 'Added BEGIN IMMEDIATE for safe FTS5 reconciliation.',
    });
    assert.equal(v2.state, 'approved');
    assert.equal(v2.previous_revision, v1.version);

    const vault = createVault(vaultRoot, 'oracle');
    const readCurrent = vault.read({ id: 'sqlite-wal' });
    assert.equal(readCurrent.version, v2.version);
    assert.match(readCurrent.quote, /BEGIN IMMEDIATE/);

    const readOld = vault.read({ id: 'sqlite-wal', version: v1.version });
    assert.equal(readOld.status, 'superseded');
    assert.equal(readOld.superseded_by_version, v2.version);
    assert.doesNotMatch(readOld.quote, /BEGIN IMMEDIATE/);

    // Deterministic orient truncation & priority: project doc first, then decisions; overflow populates omitted_atlas.
    const projFile = path.join(base, 'proj-alpha.md');
    fs.writeFileSync(projFile, '# Project Alpha\n\nActive project context must survive truncation ahead of older decisions.\n');
    approveLocal(vaultRoot, projFile, { id: 'proj-alpha', kind: 'project', project: 'alpha' });

    const longLine = 'Detailed engineering rationale line with concrete architecture context and measurements. '.repeat(2);
    for (let i = 0; i < 35; i++) {
      const f = path.join(base, `dec-${i}.md`);
      fs.writeFileSync(f, `# Decision ${i}\n\n${(longLine + '\n').repeat(15)}`);
      approveLocal(vaultRoot, f, { id: `dec-${i}`, kind: 'decision', rationale: `Reason ${i}` });
    }
    const oriented = vault.orient({ project: 'alpha' });
    assert.equal(oriented.truncated, true);
    assert.equal(oriented.evidence[0].id, 'proj-alpha');
    assert.ok(oriented.omitted > 0);
    assert.ok(oriented.omitted_atlas.length > 0);
    assert.ok(Buffer.byteLength(JSON.stringify(oriented)) <= 32_768);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('connect and disconnect preserve Codex TOML comments, unrelated servers, and pin Node binary', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const codexToml = path.join(base, 'config.toml');
  const codexHooks = path.join(base, 'hooks.json');
  const claudeJson = path.join(base, 'claude.json');
  const claudeSettings = path.join(base, 'claude-settings.json');

  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    fs.writeFileSync(codexToml, [
      '# Top comment that must survive',
      'model = "gpt-6.2-sol"',
      '',
      '[mcp_servers.tinyfish]',
      '# Keep this server untouched',
      'url = "https://agent.tinyfish.ai/mcp"',
      '',
    ].join('\n'));
    fs.writeFileSync(codexHooks, JSON.stringify({
      hooks: {
        UserPromptSubmit: [{ hooks: [{ type: 'command', command: 'echo keep-me', timeout: 5 }] }],
      },
    }, null, 2) + '\n');

    const conn = connectHarness('codex', {
      root: vaultRoot,
      synth: 'rowan',
      paths: { configPath: codexToml, hooksPath: codexHooks },
    });
    assert.equal(conn.state, 'connected');
    assert.equal(conn.node, process.execPath);

    const afterToml = fs.readFileSync(codexToml, 'utf8');
    assert.match(afterToml, /# Top comment that must survive/);
    assert.match(afterToml, /# Keep this server untouched/);
    const parsed = TOML.parse(afterToml);
    assert.equal(parsed.mcp_servers.tinyfish.url, 'https://agent.tinyfish.ai/mcp');
    assert.equal(parsed.mcp_servers.memory.command, process.execPath);
    assert.ok(parsed.mcp_servers.memory.args.includes('--no-warnings=ExperimentalWarning'));

    // Connect is idempotent (no duplicate hooks on second run).
    connectHarness('codex', {
      root: vaultRoot,
      synth: 'rowan',
      paths: { configPath: codexToml, hooksPath: codexHooks },
    });
    const hooksAfter = JSON.parse(fs.readFileSync(codexHooks, 'utf8'));
    assert.equal(hooksAfter.hooks.UserPromptSubmit.length, 2); // echo keep-me + 1 00system hook
    assert.equal(hooksAfter.hooks.Stop.length, 1);

    // Surgical disconnect removes ONLY 00system entries.
    const disc = disconnectHarness('codex', { paths: { configPath: codexToml, hooksPath: codexHooks } });
    assert.equal(disc.state, 'disconnected');
    const cleanedToml = fs.readFileSync(codexToml, 'utf8');
    assert.match(cleanedToml, /# Top comment that must survive/);
    const reparsed = TOML.parse(cleanedToml);
    assert.equal(reparsed.mcp_servers.memory, undefined);
    assert.equal(reparsed.mcp_servers.tinyfish.url, 'https://agent.tinyfish.ai/mcp');

    const hooksCleaned = JSON.parse(fs.readFileSync(codexHooks, 'utf8'));
    assert.equal(hooksCleaned.hooks.UserPromptSubmit.length, 1);
    assert.equal(hooksCleaned.hooks.Stop.length, 0);

    // Claude JSON connect + disconnect + refuse clobbering foreign memory server.
    fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { memory: { command: 'other-tool', args: [] } } }));
    assert.throws(() => connectHarness('claude', {
      root: vaultRoot,
      synth: 'oracle',
      paths: { configPath: claudeJson, hooksPath: claudeSettings },
    }), /does not belong to 00system/);

    fs.writeFileSync(claudeJson, JSON.stringify({ mcpServers: { unrelated: { command: 'keep', args: [] } } }));
    connectHarness('claude', {
      root: vaultRoot,
      synth: 'oracle',
      paths: { configPath: claudeJson, hooksPath: claudeSettings },
    });
    const cj = JSON.parse(fs.readFileSync(claudeJson, 'utf8'));
    assert.equal(cj.mcpServers.unrelated.command, 'keep');
    assert.equal(cj.mcpServers.memory.command, process.execPath);

    disconnectHarness('claude', { paths: { configPath: claudeJson, hooksPath: claudeSettings } });
    const cj2 = JSON.parse(fs.readFileSync(claudeJson, 'utf8'));
    assert.equal(cj2.mcpServers.memory, undefined);
    assert.equal(cj2.mcpServers.unrelated.command, 'keep');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('backup and restore round-trip verifies checksums and rebuilds FTS5 index; 0664 warns without crashing', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const backupDir = path.join(base, 'backup');
  const restoredRoot = path.join(base, 'restored');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    const vault = createVault(vaultRoot, 'rowan');
    vault.log({ key: 'bk-1', kind: 'note', title: 'Backup test record', body: 'Unique sentinel pineapple-rocket-42.' });

    // Group-writable 0664 file in local mode warns in health instead of crashing.
    const sharedPath = path.join(vaultRoot, 'crew/shared.md');
    fs.chmodSync(sharedPath, 0o664);
    const h = checkVault(vaultRoot, false);
    assert.equal(h.state, 'ready');
    assert.ok(h.warnings.some(w => w.path === 'crew/shared.md'));
    fs.chmodSync(sharedPath, 0o600);

    const bk = backupVault(vaultRoot, backupDir);
    assert.equal(bk.state, 'backed_up');
    assert.equal(fs.existsSync(path.join(backupDir, '.00system')), false);

    const rs = restoreVault(backupDir, restoredRoot);
    assert.equal(rs.state, 'restored');
    assert.equal(rs.verified_manifest, true);

    const restoredVault = createVault(restoredRoot, 'rowan');
    const found = restoredVault.search({ query: 'pineapple-rocket-42' });
    assert.equal(found.state, 'matched');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('concurrent multi-process recall_search and capture succeed cleanly under SQLite WAL', async () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    const vault = createVault(vaultRoot, 'rowan');
    for (let i = 0; i < 10; i++) {
      vault.log({ key: `seed-${i}`, kind: 'note', title: `Seed ${i}`, body: `Concurrent search target item ${i}.` });
    }

    // Spawn 6 parallel CLI processes hitting reindex/health + capture simultaneously.
    const runs = [];
    for (let i = 0; i < 4; i++) {
      runs.push(new Promise((resolve, reject) => {
        const p = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', 'health', '--root', vaultRoot]);
        let out = '';
        let err = '';
        p.stdout.on('data', d => { out += d; });
        p.stderr.on('data', d => { err += d; });
        p.on('close', code => code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`exit ${code}: ${err}`)));
      }));
    }
    for (let i = 0; i < 2; i++) {
      runs.push(new Promise((resolve, reject) => {
        const p = spawn(process.execPath, ['--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', 'capture', '--root', vaultRoot, '--harness', 'codex', '--caller', 'rowan']);
        let out = '';
        let err = '';
        p.stdout.on('data', d => { out += d; });
        p.stderr.on('data', d => { err += d; });
        p.stdin.end(JSON.stringify({
          hook_event_name: 'UserPromptSubmit',
          session_id: `concurrent-${i}`,
          prompt: `Concurrent capture prompt number ${i} with enough detail to keep.`,
        }));
        p.on('close', code => code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`exit ${code}: ${err}`)));
      }));
    }
    const results = await Promise.all(runs);
    assert.equal(results.length, 6);
    assert.ok(fs.existsSync(path.join(vaultRoot, '.00system/recall.sqlite-wal')) || fs.existsSync(path.join(vaultRoot, '.00system/recall.sqlite')));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('MCP stdio server responds cleanly on JSON-RPC with zero stdout/stderr noise', async () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });

    const proc = spawn(process.execPath, [
      '--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', 'stdio', '--root', vaultRoot, '--caller', 'rowan',
    ], { stdio: ['pipe', 'pipe', 'pipe'] });

    let stderr = '';
    proc.stderr.on('data', d => { stderr += d.toString(); });

    const lines = [];
    let buffer = '';
    const gotMessage = new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new Error('MCP stdio timeout')), 8000);
      proc.stdout.on('data', chunk => {
        buffer += chunk.toString();
        let idx;
        while ((idx = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, idx).trim();
          buffer = buffer.slice(idx + 1);
          if (!line) continue;
          const parsed = JSON.parse(line);
          lines.push(parsed);
          if (parsed.id === 2) {
            clearTimeout(timer);
            resolve();
          }
        }
      });
    });

    proc.stdin.write(JSON.stringify({
      jsonrpc: '2.0', id: 1, method: 'initialize',
      params: { protocolVersion: '2024-11-05', capabilities: {}, clientInfo: { name: 'test', version: '1.0' } },
    }) + '\n');
    proc.stdin.write(JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized', params: {} }) + '\n');
    proc.stdin.write(JSON.stringify({
      jsonrpc: '2.0', id: 2, method: 'tools/call',
      params: { name: 'orient', arguments: {} },
    }) + '\n');

    await gotMessage;
    proc.kill();

    assert.equal(stderr.trim(), '', `Expected clean stderr, got: ${stderr}`);
    const orientResp = lines.find(m => m.id === 2);
    const payload = JSON.parse(orientResp.result.content[0].text);
    assert.equal(payload.synth, 'rowan');
    assert.equal(payload.trusted[0].path, 'crew/shared.md');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('capture recovers sequence after backup/restore, serializes same-session concurrency, guards turn_id, and stays filtered on repeated Stop', async () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const backupDir = path.join(base, 'backup');
  const restoredRoot = path.join(base, 'restored');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });

    // Turn 1 before backup.
    const t1 = acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-resume',
        turn_id: 'turn-1',
        prompt: 'First prompt before backup that must never be overwritten.',
        event_at: '2026-11-15T10:00:00Z',
      },
      env: {},
    });
    acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-resume',
        turn_id: 'turn-1',
        last_assistant_message: 'First detailed reply preserved across restore.',
        event_at: '2026-11-15T10:00:10Z',
      },
      env: {},
    });

    backupVault(vaultRoot, backupDir);
    restoreVault(backupDir, restoredRoot);

    // Replaying Stop for an ALREADY-COMPLETED turn after backup/restore must update that same file in place (no duplicate).
    const replayStop1 = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-resume',
        turn_id: 'turn-1',
        last_assistant_message: 'Replayed final reply for turn 1 after backup restore.',
        event_at: '2026-11-15T10:00:15Z',
      },
      env: {},
    });
    assert.equal(replayStop1.state, 'updated');
    assert.equal(replayStop1.path, t1.path);
    assert.match(fs.readFileSync(path.join(restoredRoot, t1.path), 'utf8'), /First prompt before backup/);
    assert.match(fs.readFileSync(path.join(restoredRoot, t1.path), 'utf8'), /Replayed final reply for turn 1/);

    // Resuming the SAME session in the SAME month after restore must allocate seq 0002, preserving turn 1.
    const t2 = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-resume',
        turn_id: 'turn-2',
        prompt: 'Second prompt after restore in the same month.',
        event_at: '2026-11-16T10:00:00Z',
      },
      env: {},
    });
    assert.notEqual(t2.path, t1.path);
    assert.match(t2.path, /-0002\.md$/);
    assert.match(fs.readFileSync(path.join(restoredRoot, t1.path), 'utf8'), /First prompt before backup/);

    // Mismatched turn_id on Stop must not overwrite turn-2 AND must not strand turn-2 when its real Stop arrives later.
    const mismatchStop = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-resume',
        turn_id: 'turn-999',
        last_assistant_message: 'Unrelated late reply for turn 999 that should not pair with turn 2.',
        event_at: '2026-11-16T10:00:20Z',
      },
      env: {},
    });
    assert.notEqual(mismatchStop.path, t2.path);
    assert.match(fs.readFileSync(path.join(restoredRoot, t2.path), 'utf8'), /status: "in_flight"/);

    // Matching Stop for turn-2 arriving AFTER the mismatched Stop must still pair cleanly with turn-2.
    const matchedStop = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-resume',
        turn_id: 'turn-2',
        last_assistant_message: 'Matching reply for turn 2 after delayed out-of-order Stop.',
        event_at: '2026-11-16T10:00:30Z',
      },
      env: {},
    });
    assert.equal(matchedStop.path, t2.path);
    const pairedT2 = fs.readFileSync(path.join(restoredRoot, t2.path), 'utf8');
    assert.match(pairedT2, /status: "complete"/);
    assert.match(pairedT2, /Second prompt after restore/);
    assert.match(pairedT2, /Matching reply for turn 2/);

    // Large valid prompt (45,000 chars with quotes/newlines whose JSON encoding would exceed 64 KiB) pairs cleanly.
    const hugePrompt = ('Line with "quotes" and detail about capture limits.\n').repeat(900);
    assert.ok(hugePrompt.length > 40_000 && hugePrompt.length < 60_000);
    const bigStage = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-large',
        turn_id: 'big-1',
        prompt: hugePrompt,
        event_at: '2026-11-16T10:30:00Z',
      },
      env: {},
    });
    assert.equal(bigStage.state, 'staged');
    const bigStop = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-large',
        turn_id: 'big-1',
        last_assistant_message: 'Paired reply for the 45,000 character prompt succeeded cleanly.',
        event_at: '2026-11-16T10:30:10Z',
      },
      env: {},
    });
    assert.equal(bigStop.state, 'committed');
    assert.equal(bigStop.path, bigStage.path);
    const bigRaw = fs.readFileSync(path.join(restoredRoot, bigStage.path), 'utf8');
    assert.match(bigRaw, /Paired reply for the 45,000 character prompt/);

    // Two pending prompts across backup/restore must recover turn_hash and pair earlier prompt's Stop to the earlier file.
    const pA = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-two-pending',
        turn_id: 'pend-A',
        prompt: 'Earlier pending prompt Alpha before restore.',
        event_at: '2026-11-18T10:00:00Z',
      },
      env: {},
    });
    const pB = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-two-pending',
        turn_id: 'pend-B',
        prompt: 'Newer pending prompt Beta before restore.',
        event_at: '2026-11-18T10:01:00Z',
      },
      env: {},
    });
    const bk2 = path.join(base, 'backup-two-pending');
    const rs2 = path.join(base, 'restored-two-pending');
    backupVault(restoredRoot, bk2);
    restoreVault(bk2, rs2);

    const stopA = acceptLocalCapture(rs2, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-two-pending',
        turn_id: 'pend-A',
        last_assistant_message: 'Reply specifically for earlier prompt Alpha after restore.',
        event_at: '2026-11-18T10:02:00Z',
      },
      env: {},
    });
    assert.equal(stopA.path, pA.path, 'Earlier Stop after restore must finalize earlier prompt, not newer prompt');
    assert.match(fs.readFileSync(path.join(rs2, pA.path), 'utf8'), /status: "complete"/);
    assert.match(fs.readFileSync(path.join(rs2, pA.path), 'utf8'), /Reply specifically for earlier prompt Alpha/);
    assert.match(fs.readFileSync(path.join(rs2, pB.path), 'utf8'), /status: "in_flight"/);

    // CRLF prompt containing a quoted "## Assistant (rowan)" heading must NOT be truncated on Stop.
    const crlfPrompt = 'First line\r\n\r\n## Assistant (rowan)\r\nQuoted assistant text\r\nTrailing user line must survive';
    const crlfStage = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-crlf',
        turn_id: 'crlf-1',
        prompt: crlfPrompt,
        event_at: '2026-11-18T11:00:00Z',
      },
      env: {},
    });
    const crlfStop = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-crlf',
        turn_id: 'crlf-1',
        last_assistant_message: 'Final reply preserving full CRLF user prompt intact.',
        event_at: '2026-11-18T11:00:05Z',
      },
      env: {},
    });
    assert.equal(crlfStop.path, crlfStage.path);
    const crlfFinal = fs.readFileSync(path.join(restoredRoot, crlfStage.path), 'utf8');
    assert.match(crlfFinal, /Trailing user line must survive/);
    assert.match(crlfFinal, /Final reply preserving full CRLF user prompt intact/);

    // Replaying Stop on that completed quoted-heading prompt AFTER backup/restore must preserve the full prompt without truncation.
    const bkCrlf = path.join(base, 'backup-crlf');
    const rsCrlf = path.join(base, 'restored-crlf');
    backupVault(restoredRoot, bkCrlf);
    restoreVault(bkCrlf, rsCrlf);
    const crlfReplay = acceptLocalCapture(rsCrlf, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-crlf',
        turn_id: 'crlf-1',
        last_assistant_message: 'Replayed final reply after restore keeping quoted assistant heading intact.',
        event_at: '2026-11-18T11:00:09Z',
      },
      env: {},
    });
    assert.equal(crlfReplay.state, 'updated');
    assert.equal(crlfReplay.path, crlfStage.path);
    const crlfAfterReplay = fs.readFileSync(path.join(rsCrlf, crlfStage.path), 'utf8');
    assert.match(crlfAfterReplay, /Trailing user line must survive/);
    assert.match(crlfAfterReplay, /Replayed final reply after restore/);

    // Restored LEGACY completed turn (no prompt-len tag) whose old reply quotes "## Assistant (...)" must NOT absorb old reply into User section.
    const legStage = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-legacy-reply',
        turn_id: 'leg-1',
        prompt: 'Original short user prompt.',
        event_at: '2026-11-18T11:05:00Z',
      },
      env: {},
    });
    acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-legacy-reply',
        turn_id: 'leg-1',
        last_assistant_message: 'Old reply intro.\n\n## Assistant (quoted)\nNested assistant quote.',
        event_at: '2026-11-18T11:05:05Z',
      },
      env: {},
    });
    // Strip prompt-len tag from canonical file to simulate a pre-upgrade turn before backup/restore.
    const legAbs = path.join(restoredRoot, legStage.path);
    const legWithoutLen = fs.readFileSync(legAbs, 'utf8').replace(/,"prompt-len:\d+"/, '');
    fs.writeFileSync(legAbs, legWithoutLen);
    const bkLeg = path.join(base, 'backup-legacy');
    const rsLeg = path.join(base, 'restored-legacy');
    backupVault(restoredRoot, bkLeg);
    restoreVault(bkLeg, rsLeg);
    const legReplay = acceptLocalCapture(rsLeg, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-legacy-reply',
        turn_id: 'leg-1',
        last_assistant_message: 'Old reply intro.\n\n## Assistant (quoted)\nNested assistant quote.',
        event_at: '2026-11-18T11:05:09Z',
      },
      env: {},
    });
    assert.equal(legReplay.state, 'already_committed');
    assert.equal(legReplay.path, legStage.path);
    assert.equal(fs.readFileSync(path.join(rsLeg, legStage.path), 'utf8'), legWithoutLen);

    // Legacy upgrade case: an in_flight record whose state file has an inflated CRLF prompt_len must still preserve the full prompt.
    const upgStage = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-upgrade-crlf',
        turn_id: 'upg-1',
        prompt: 'Header\n\n## Assistant (rowan)\nQuoted block\nMust survive upgrade',
        event_at: '2026-11-18T11:10:00Z',
      },
      env: {},
    });
    const upgStatePath = path.join(
      restoredRoot, '.00system', 'capture-state', `codex-${hash('sess-upgrade-crlf').slice(0, 16)}.json`,
    );
    const upgState = JSON.parse(fs.readFileSync(upgStatePath, 'utf8'));
    upgState.active.prompt_len += 10; // simulate legacy CRLF length mismatch
    upgState.turns[0].prompt_len += 10;
    fs.writeFileSync(upgStatePath, JSON.stringify(upgState) + '\n');
    const upgStop = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-upgrade-crlf',
        turn_id: 'upg-1',
        last_assistant_message: 'Upgrade reply preserving full in_flight body.',
        event_at: '2026-11-18T11:10:05Z',
      },
      env: {},
    });
    assert.equal(upgStop.path, upgStage.path);
    assert.match(fs.readFileSync(path.join(restoredRoot, upgStage.path), 'utf8'), /Must survive upgrade/);

    // Repeated Stop after a filtered trivial ack must stay filtered and create no standalone file.
    const triv = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'UserPromptSubmit',
        session_id: 'sess-ack',
        turn_id: 'ack-1',
        prompt: 'thanks',
        event_at: '2026-11-16T11:00:00Z',
      },
      env: {},
    });
    const stop1 = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-ack',
        turn_id: 'ack-1',
        last_assistant_message: 'Sure!',
        event_at: '2026-11-16T11:00:05Z',
      },
      env: {},
    });
    assert.equal(stop1.state, 'filtered_trivial');
    assert.equal(fs.existsSync(path.join(restoredRoot, triv.path)), false);

    const stop2 = acceptLocalCapture(restoredRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: {
        hook_event_name: 'Stop',
        session_id: 'sess-ack',
        turn_id: 'ack-1',
        last_assistant_message: 'Sure!',
        event_at: '2026-11-16T11:00:06Z',
      },
      env: {},
    });
    assert.equal(stop2.state, 'filtered_trivial');
    assert.equal(fs.existsSync(path.join(restoredRoot, triv.path)), false);

    // Concurrent same-session submissions serialize cleanly into distinct sequences.
    const raceRuns = [];
    for (let i = 0; i < 4; i++) {
      raceRuns.push(new Promise((resolve, reject) => {
        const p = spawn(process.execPath, [
          '--no-warnings=ExperimentalWarning', INDEX_JS, 'memory', 'capture',
          '--root', restoredRoot, '--harness', 'codex', '--caller', 'rowan',
        ]);
        let out = '';
        let err = '';
        p.stdout.on('data', d => { out += d; });
        p.stderr.on('data', d => { err += d; });
        p.stdin.end(JSON.stringify({
          hook_event_name: 'UserPromptSubmit',
          session_id: 'sess-same-race',
          turn_id: `race-turn-${i}`,
          prompt: `Concurrent same-session turn number ${i} with full details.`,
          event_at: '2026-11-17T10:00:00Z',
        }));
        p.on('close', code => code === 0 ? resolve(JSON.parse(out)) : reject(new Error(`exit ${code}: ${err}`)));
      }));
    }
    const raceResults = await Promise.all(raceRuns);
    const uniquePaths = new Set(raceResults.map(r => r.path));
    assert.equal(uniquePaths.size, 4, 'All 4 concurrent same-session captures must get distinct files');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('capture state enforces vault path confinement and rejects symlinked or forged state files', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const outsideSentinel = path.join(base, 'outside-secret.txt');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    fs.writeFileSync(outsideSentinel, 'DO_NOT_DELETE_OR_OVERWRITE\n');

    const stateDir = path.join(vaultRoot, '.00system', 'capture-state');
    const stateFile = path.join(stateDir, `codex-${hash('sess-evil').slice(0, 16)}.json`);

    // Case 1: symlinked state file must be refused cleanly via O_NOFOLLOW.
    const evilJson = path.join(base, 'forged.json');
    fs.writeFileSync(evilJson, JSON.stringify({
      schema: 2,
      seq: 1,
      active: {
        id: 'codex-000000000000-0001',
        harness: 'codex',
        sessionShort: '000000000000',
        seq: 1,
        ym: '2026/11',
        relative: '../../../outside-secret.txt',
        prompt: 'ok',
        turnId: 't1',
      },
    }));
    fs.symlinkSync(evilJson, stateFile);
    assert.throws(() => acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'Stop', session_id: 'sess-evil', turn_id: 't1', last_assistant_message: 'ok' },
      env: {},
    }), /Symbolic links|ELOOP|regular files/);
    assert.equal(fs.readFileSync(outsideSentinel, 'utf8'), 'DO_NOT_DELETE_OR_OVERWRITE\n');
    fs.unlinkSync(stateFile);

    // Case 2: corrupted state file with traversal ym must never touch outside files.
    fs.writeFileSync(stateFile, JSON.stringify({
      schema: 2,
      seq: 1,
      active: {
        id: 'codex-000000000000-0001',
        harness: 'codex',
        sessionShort: '000000000000',
        seq: 1,
        ym: '../../../../tmp',
        prompt: 'ok',
        turnId: 't1',
      },
    }));
    acceptLocalCapture(vaultRoot, {
      harness: 'codex',
      caller: 'rowan',
      payload: { hook_event_name: 'Stop', session_id: 'sess-evil', turn_id: 't1', last_assistant_message: 'ok' },
      env: {},
    });
    assert.equal(fs.readFileSync(outsideSentinel, 'utf8'), 'DO_NOT_DELETE_OR_OVERWRITE\n');
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('reconciliation preserves moved historical records, detects fast in-place edits, and matches recall_read on duplicate IDs', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    const vault = createVault(vaultRoot, 'rowan');

    const moved = vault.log({
      key: 'hist-move-1',
      kind: 'note',
      title: 'Historical movable record',
      body: 'Unique token zebra-orbit-77 for move tracking.',
      event_at: '2026-01-10T12:00:00Z',
    });
    const edited = vault.log({
      key: 'hist-edit-1',
      kind: 'note',
      title: 'Historical editable record',
      body: 'Original body token alpha-before-11.',
      event_at: '2026-01-11T12:00:00Z',
    });

    // Prime FTS5 index cache.
    assert.equal(vault.search({ query: 'zebra-orbit-77' }).state, 'matched');
    assert.equal(vault.search({ query: 'alpha-before-11' }).state, 'matched');

    // Move record to a new historical month folder.
    const oldAbs = path.join(vaultRoot, moved.path);
    const newDir = path.join(vaultRoot, 'sources/events/2026/02');
    fs.mkdirSync(newDir, { recursive: true });
    const newRel = `sources/events/2026/02/${path.basename(moved.path)}`;
    fs.renameSync(oldAbs, path.join(vaultRoot, newRel));

    const afterMove = vault.search({ query: 'zebra-orbit-77' });
    assert.equal(afterMove.state, 'matched');
    assert.equal(afterMove.results[0].path, newRel);

    // Fast in-place edit inside historical directory (same path).
    const editAbs = path.join(vaultRoot, edited.path);
    const updatedRaw = fs.readFileSync(editAbs, 'utf8').replace('alpha-before-11', 'omega-after-99-updated');
    fs.writeFileSync(editAbs, updatedRaw);
    const afterEdit = vault.search({ query: 'omega-after-99-updated' });
    assert.equal(afterEdit.state, 'matched');
    assert.equal(afterEdit.results[0].id, edited.id);

    // Two newly seen files sharing one stable ID must BOTH enter quarantine and disagree with neither search nor read.
    const dupDir = path.join(vaultRoot, 'sources/events/2026/03');
    fs.mkdirSync(dupDir, { recursive: true });
    const dupContent = fs.readFileSync(editAbs, 'utf8')
      .replace(`id: "${edited.id}"`, 'id: "dup-collision-id"')
      .replace('omega-after-99-updated', 'collision-needle-555');
    fs.writeFileSync(path.join(dupDir, 'dup-a.md'), dupContent);
    fs.writeFileSync(path.join(dupDir, 'dup-b.md'), dupContent);

    const dupSearch1 = vault.search({ query: 'collision-needle-555' });
    assert.equal(dupSearch1.state, 'no_match');
    assert.ok(dupSearch1.quarantine.some(q => q.path === 'sources/events/2026/03/dup-a.md'));
    assert.ok(dupSearch1.quarantine.some(q => q.path === 'sources/events/2026/03/dup-b.md'));
    assert.throws(() => vault.read({ id: 'dup-collision-id' }), /unavailable/);

    // Subsequent cached search must still surface persisted quarantine diagnostics.
    const dupSearch2 = vault.search({ query: 'zebra-orbit-77' });
    assert.ok(dupSearch2.quarantine.some(q => q.path === 'sources/events/2026/03/dup-a.md'));
    assert.ok(dupSearch2.quarantine.some(q => q.path === 'sources/events/2026/03/dup-b.md'));

    // Cross-scope ID collision (atlas + sources sharing one ID) must quarantine BOTH and agree across search, read, and health.
    const crossDraft = path.join(base, 'cross-dec.md');
    fs.writeFileSync(crossDraft, '# Cross scope decision\n\nUnique atlas token atlas-only-sentinel-888.\n');
    approveLocal(vaultRoot, crossDraft, { id: 'cross-id', kind: 'decision', rationale: 'test cross-scope collision' });
    const crossSource = fs.readFileSync(editAbs, 'utf8')
      .replace(`id: "${edited.id}"`, 'id: "cross-id"')
      .replace('omega-after-99-updated', 'source-only-sentinel-777');
    fs.writeFileSync(path.join(dupDir, 'cross-source.md'), crossSource);

    const crossSearchAll = vault.search({ query: 'atlas-only-sentinel-888' });
    assert.equal(crossSearchAll.state, 'no_match');
    assert.ok(crossSearchAll.quarantine.some(q => q.path === 'atlas/decisions/cross-id.md'));
    assert.ok(crossSearchAll.quarantine.some(q => q.path === 'sources/events/2026/03/cross-source.md'));

    const crossSearchAtlas = vault.search({ query: 'atlas-only-sentinel-888', scope: 'atlas' });
    assert.equal(crossSearchAtlas.state, 'no_match');
    assert.throws(() => vault.read({ id: 'cross-id' }), /unavailable/);
    const crossHealth = checkVault(vaultRoot, false);
    assert.equal(crossHealth.state, 'degraded');
    assert.ok(crossHealth.quarantine.some(q => q.path === 'atlas/decisions/cross-id.md'));
    assert.ok(crossHealth.quarantine.some(q => q.path === 'sources/events/2026/03/cross-source.md'));

    // 1 atlas record + 2 duplicate source records sharing one ID must quarantine ALL THREE across search, read, and health.
    const tripleDraft = path.join(base, 'triple-dec.md');
    fs.writeFileSync(tripleDraft, '# Triple collision decision\n\nUnique token triple-atlas-sentinel-999.\n');
    approveLocal(vaultRoot, tripleDraft, { id: 'triple-id', kind: 'decision', rationale: 'test 1+2 collision' });
    const tripleSource = fs.readFileSync(editAbs, 'utf8')
      .replace(`id: "${edited.id}"`, 'id: "triple-id"')
      .replace('omega-after-99-updated', 'triple-source-sentinel-111');
    fs.writeFileSync(path.join(dupDir, 'triple-src-1.md'), tripleSource);
    fs.writeFileSync(path.join(dupDir, 'triple-src-2.md'), tripleSource);

    assert.equal(vault.search({ query: 'triple-atlas-sentinel-999' }).state, 'no_match');
    assert.throws(() => vault.read({ id: 'triple-id' }), /unavailable/);
    const tripleHealth = checkVault(vaultRoot, false);
    assert.equal(tripleHealth.state, 'degraded');
    assert.ok(tripleHealth.quarantine.some(q => q.path === 'atlas/decisions/triple-id.md'));
    assert.ok(tripleHealth.quarantine.some(q => q.path === 'sources/events/2026/03/triple-src-1.md'));
    assert.ok(tripleHealth.quarantine.some(q => q.path === 'sources/events/2026/03/triple-src-2.md'));

    // An atlas-only caller must ALSO reject the colliding atlas record in both search and read without leaking source paths.
    const regFile = path.join(vaultRoot, 'crew/registrations.json');
    const regObj = JSON.parse(fs.readFileSync(regFile, 'utf8'));
    regObj.callers.push({ name: 'atlas-reader', synth: 'rowan', worker: true, scopes: ['atlas'] });
    fs.writeFileSync(regFile, JSON.stringify(regObj, null, 2) + '\n');
    const atlasOnly = createVault(vaultRoot, 'atlas-reader');
    const atlasOnlySearch = atlasOnly.search({ query: 'triple-atlas-sentinel-999' });
    assert.equal(atlasOnlySearch.state, 'no_match');
    assert.ok(atlasOnlySearch.quarantine.some(q => q.path === 'atlas/decisions/triple-id.md'));
    assert.equal(atlasOnlySearch.quarantine.some(q => q.path.startsWith('sources/')), false);
    assert.throws(() => atlasOnly.read({ id: 'triple-id' }), /unavailable/);
    const atlasOnlyOrient = atlasOnly.orient();
    assert.equal(atlasOnlyOrient.evidence.some(e => e.id === 'triple-id'), false);
    assert.ok(atlasOnlyOrient.quarantine.some(q => q.path === 'atlas/decisions/triple-id.md'));
    assert.equal(atlasOnlyOrient.quarantine.some(q => q.path.startsWith('sources/')), false);

    // Cross-scope collision when Atlas copy has a stale approval digest must quarantine the colliding source copy across ALL tools.
    const staleDraft = path.join(base, 'stale-dec.md');
    fs.writeFileSync(staleDraft, '# Stale cross decision\n\nOriginal reviewed body.\n');
    approveLocal(vaultRoot, staleDraft, { id: 'stale-cross-id', kind: 'decision', rationale: 'test stale + source collision' });
    const staleAtlasAbs = path.join(vaultRoot, 'atlas/decisions/stale-cross-id.md');
    fs.appendFileSync(staleAtlasAbs, '\nUnapproved hand edit breaking digest.\n');
    const staleSource = fs.readFileSync(editAbs, 'utf8')
      .replace(`id: "${edited.id}"`, 'id: "stale-cross-id"')
      .replace('omega-after-99-updated', 'stale-source-sentinel-444');
    fs.writeFileSync(path.join(dupDir, 'stale-cross-source.md'), staleSource);

    assert.equal(vault.search({ query: 'stale-source-sentinel-444' }).state, 'no_match');
    assert.throws(() => vault.read({ id: 'stale-cross-id' }), /unavailable/);
    const staleHealth = checkVault(vaultRoot, false);
    assert.equal(staleHealth.state, 'degraded');
    assert.ok(staleHealth.quarantine.some(q => q.path === 'atlas/decisions/stale-cross-id.md'));
    assert.ok(staleHealth.quarantine.some(q => q.path === 'sources/events/2026/03/stale-cross-source.md'));

    // Orphaned Atlas revision marker (base record missing) sharing an ID with a source note must quarantine the source note across search, read, and health.
    const orphanDraft = path.join(base, 'orphan-dec.md');
    fs.writeFileSync(orphanDraft, '# Orphaned rev base\n\nVersion 1.\n');
    const ov1 = approveLocal(vaultRoot, orphanDraft, { id: 'orphan-rev-id', kind: 'decision', rationale: 'v1' });
    fs.writeFileSync(orphanDraft, '# Orphaned rev base\n\nVersion 2.\n');
    approveLocal(vaultRoot, orphanDraft, { id: 'orphan-rev-id', kind: 'decision', rationale: 'v2' });
    // Remove base record to simulate a partial restore leaving only atlas/revisions/orphan-rev-id/* behind.
    fs.unlinkSync(path.join(vaultRoot, ov1.storage_path));
    const orphanSource = fs.readFileSync(editAbs, 'utf8')
      .replace(`id: "${edited.id}"`, 'id: "orphan-rev-id"')
      .replace('omega-after-99-updated', 'orphan-source-sentinel-666');
    fs.writeFileSync(path.join(dupDir, 'orphan-rev-source.md'), orphanSource);

    assert.equal(vault.search({ query: 'orphan-source-sentinel-666' }).state, 'no_match');
    assert.throws(() => vault.read({ id: 'orphan-rev-id' }), /unavailable/);
    const orphanHealth = checkVault(vaultRoot, false);
    assert.equal(orphanHealth.state, 'degraded');
    assert.ok(orphanHealth.quarantine.some(q => q.path === 'sources/events/2026/03/orphan-rev-source.md'));
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('strict mode requires shared pin, filters unattested orient records, and rejects keyless hook promotion evidence', () => {
  const strictTmpRoot = fs.existsSync('/tmp') ? '/tmp' : os.tmpdir();
  const base = fs.mkdtempSync(path.join(strictTmpRoot, '00system-strict-'));
  fs.chmodSync(base, 0o700);
  const vaultRoot = path.join(base, 'strict-memory');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', mode: 'strict', saveConfig: false });
    pinIdentities(vaultRoot, { clear: false });

    // Missing policy.shared pin must fail closed in strict mode.
    const regPath = path.join(vaultRoot, 'crew/registrations.json');
    const reg = JSON.parse(fs.readFileSync(regPath, 'utf8'));
    const savedSharedPin = reg.shared;
    delete reg.shared;
    fs.writeFileSync(regPath, JSON.stringify(reg, null, 2) + '\n');
    assert.throws(() => createVault(vaultRoot, 'rowan'), /Strict vault requires pinned SHA-256 for crew\/shared\.md/);

    // Restore shared pin and verify strict orient works cleanly.
    reg.shared = savedSharedPin;
    reg.callers.push({
      name: 'keyless-hook',
      synth: 'rowan',
      scopes: ['sources'],
      writer: {
        channel: 'hook',
        author: { id: 'owner', role: 'user' },
        authority: 'user_statement',
        state: 'active',
      },
    });
    fs.writeFileSync(regPath, JSON.stringify(reg, null, 2) + '\n');

    // A valid noncolliding source note in strict mode with an empty Atlas must remain searchable, readable, and ready (never self-collide).
    const strictVault = createVault(vaultRoot, 'rowan');
    const strictNote = strictVault.log({
      key: 'strict-search-ok',
      kind: 'note',
      title: 'Strict mode searchable note',
      body: 'Unique strict searchable sentinel obsidian-quartz-321.',
      event_at: '2026-11-29T12:00:00Z',
    });
    const strictFound = strictVault.search({ query: 'obsidian-quartz-321' });
    assert.equal(strictFound.state, 'matched');
    assert.equal(strictFound.results[0].id, strictNote.id);
    const strictRead = strictVault.read({ id: strictNote.id, version: strictNote.version });
    assert.match(strictRead.quote, /obsidian-quartz-321/);
    const strictHealthClean = checkVault(vaultRoot, true);
    assert.equal(strictHealthClean.state, 'ready');
    assert.equal(strictHealthClean.records, 1);
    assert.equal(strictHealthClean.quarantine.length, 0);

    // Place a local owner_cli decision (no signed evidence) in strict vault -> strict orient must quarantine/omit it.
    const localVault = path.join(base, 'local-helper');
    initialize(localVault, { synth: 'rowan', owner: 'owner', mode: 'local', saveConfig: false });
    const draft = path.join(base, 'draft.md');
    fs.writeFileSync(draft, '# Local decision\n\nUnsigned local approval.\n');
    const localApproved = approveLocal(localVault, draft, { id: 'unsigned-dec', kind: 'decision', rationale: 'test' });
    const unsignedTarget = path.join(vaultRoot, 'atlas/decisions/unsigned-dec.md');
    fs.copyFileSync(path.join(localVault, localApproved.storage_path), unsignedTarget);
    fs.chmodSync(unsignedTarget, 0o600);

    const strictOrient = strictVault.orient();
    assert.equal(strictOrient.evidence.some(e => e.id === 'unsigned-dec'), false);
    assert.ok(strictOrient.quarantine.some(q => q.path === 'atlas/decisions/unsigned-dec.md'));

    // Promote using a live owner statement from a hook caller lacking hook.public_key must be rejected.
    const proposalPath = path.join(base, 'proposal.md');
    const proposalRaw = [
      '---',
      'schema: 1',
      'id: "strict-dec"',
      'kind: "decision"',
      'status: "active"',
      'scope: "atlas"',
      'author: {"id":"owner","role":"user"}',
      'authority: "reviewed"',
      'trust_tier: "ed25519_attested"',
      'recorded_at: "2026-11-29T12:00:00Z"',
      'event_at: null',
      'title: "Strict decision"',
      'sources: []',
      'rationale: "Needs Ed25519 attestation."',
      '---',
      '',
      'Strict decision body.',
      '',
    ].join('\n');
    fs.writeFileSync(proposalPath, proposalRaw);
    const code = hash(proposalRaw).slice(0, 20);
    const yearDir = path.join(vaultRoot, 'sources/events/2026');
    const proofDir = path.join(yearDir, '11');
    fs.mkdirSync(yearDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(yearDir, 0o700);
    fs.mkdirSync(proofDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(proofDir, 0o700);
    const proofFile = path.join(proofDir, 'proof-keyless.md');
    fs.writeFileSync(proofFile, [
      '---',
      'schema: 1',
      'id: "proof-keyless"',
      'kind: "note"',
      'status: "active"',
      'scope: "sources"',
      'author: {"id":"owner","role":"user"}',
      'authority: "user_statement"',
      'source_channel: "hook_turn"',
      'trust_tier: "unattested_local"',
      'recorded_at: "2026-11-29T12:01:00Z"',
      'event_at: "2026-11-29T12:01:00Z"',
      'title: "Owner approval"',
      'sources: []',
      'captured_by: "keyless-hook"',
      '---',
      '',
      `APPROVE ${code}`,
      '',
    ].join('\n'), { mode: 0o600 });
    fs.chmodSync(proofFile, 0o600);

    assert.throws(() => promote(vaultRoot, proposalPath, 'proof-keyless'), /lacks a valid signed owner statement|ed25519_attested/);

    // Imported approval evidence without ed25519_attested must be rejected by strict orient.
    const impProofId = 'proof-imported-strict';
    const impProposalRaw = [
      '---',
      'schema: 1',
      'id: "imported-strict-dec"',
      'kind: "decision"',
      'status: "active"',
      'scope: "atlas"',
      'author: {"id":"owner","role":"user"}',
      'authority: "reviewed"',
      'trust_tier: "ed25519_attested"',
      'recorded_at: "2026-11-29T12:00:00Z"',
      'event_at: null',
      'title: "Imported decision"',
      'sources: ["legacy:doc"]',
      'rationale: "Imported without Ed25519."',
      '---',
      '',
      'Imported body.',
      '',
    ].join('\n');
    const impRev = hash(impProposalRaw);
    const impProofRaw = [
      '---',
      'schema: 1',
      `id: "${impProofId}"`,
      'kind: "note"',
      'status: "active"',
      'scope: "sources"',
      'author: {"id":"importer","role":"import"}',
      'authority: "imported_evidence"',
      'recorded_at: "2026-11-29T12:00:00Z"',
      'event_at: null',
      'title: "Imported approval"',
      'sources: ["legacy:approval"]',
      `approved_revision: "${impRev}"`,
      '---',
      '',
      `APPROVED owner ${impRev}`,
      '',
    ].join('\n');
    const impProofFile = path.join(proofDir, `${impProofId}.md`);
    fs.writeFileSync(impProofFile, impProofRaw, { mode: 0o600 });
    fs.chmodSync(impProofFile, 0o600);
    const impSealed = impProposalRaw.replace(
      '\n---\n',
      `\napproval: ${JSON.stringify({ actor: 'owner', evidence: impProofId, revision: impRev, evidence_version: hash(impProofRaw) })}\n---\n`,
    );
    const impTarget = path.join(vaultRoot, 'atlas/decisions/imported-strict-dec.md');
    fs.writeFileSync(impTarget, impSealed, { mode: 0o600 });
    fs.chmodSync(impTarget, 0o600);
    const strictOrientAfterImp = strictVault.orient();
    assert.equal(strictOrientAfterImp.evidence.some(e => e.id === 'imported-strict-dec'), false);
    assert.ok(strictOrientAfterImp.quarantine.some(q => q.path === 'atlas/decisions/imported-strict-dec.md'));

    // Strict mode must fail closed even when BOTH crew/shared.md AND policy.shared are removed.
    const sharedFile = path.join(vaultRoot, 'crew/shared.md');
    const savedSharedBody = fs.readFileSync(sharedFile, 'utf8');
    const regBeforeUnpin = fs.readFileSync(regPath, 'utf8');
    const regNoPin = JSON.parse(regBeforeUnpin);
    delete regNoPin.shared;
    fs.unlinkSync(sharedFile);
    fs.writeFileSync(regPath, JSON.stringify(regNoPin, null, 2) + '\n', { mode: 0o600 });
    fs.chmodSync(regPath, 0o600);
    assert.throws(() => createVault(vaultRoot, 'rowan'), /Strict vault requires pinned SHA-256/);
    assert.throws(() => promote(vaultRoot, proposalPath, 'proof-keyless'), /Strict vault requires pinned SHA-256/);
    fs.writeFileSync(sharedFile, savedSharedBody, { mode: 0o600 });
    fs.chmodSync(sharedFile, 0o600);
    fs.writeFileSync(regPath, regBeforeUnpin, { mode: 0o600 });
    fs.chmodSync(regPath, 0o600);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('connect and disconnect preserve multiline TOML values, remove quoted memory tables, preserve sibling hooks, and pre-validate both files', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const codexToml = path.join(base, 'config.toml');
  const codexHooks = path.join(base, 'hooks.json');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });

    const multilineText = 'keep line 1\n\n\n[mcp_servers.memory]\nfake = true\n\n\nkeep line 2';
    fs.writeFileSync(codexToml, [
      `notes = """\n${multilineText}\n"""`,
      '',
      '[mcp_servers."memory"]',
      `command = ${JSON.stringify(process.execPath)}`,
      `args = ["--no-warnings=ExperimentalWarning", ${JSON.stringify(INDEX_JS)}, "memory", "stdio", "--root", ${JSON.stringify(vaultRoot)}, "--caller", "rowan"]`,
      '',
      '[mcp_servers.other]',
      'url = "https://example.com/mcp"',
      '',
    ].join('\n'));
    fs.writeFileSync(codexHooks, JSON.stringify({
      hooks: {
        UserPromptSubmit: [{
          hooks: [
            { type: 'command', command: 'echo sibling-stays', timeout: 5 },
            { type: 'command', command: `${process.execPath} ${INDEX_JS} memory capture --harness codex`, timeout: 5 },
          ],
        }],
      },
    }, null, 2) + '\n');

    const disc = disconnectHarness('codex', { paths: { configPath: codexToml, hooksPath: codexHooks } });
    assert.equal(disc.state, 'disconnected');

    const parsed = TOML.parse(fs.readFileSync(codexToml, 'utf8'));
    assert.equal(parsed.notes.trim(), multilineText);
    assert.equal(parsed.mcp_servers.memory, undefined);
    assert.equal(parsed.mcp_servers.other.url, 'https://example.com/mcp');

    const hooksAfter = JSON.parse(fs.readFileSync(codexHooks, 'utf8'));
    assert.equal(hooksAfter.hooks.UserPromptSubmit.length, 1);
    assert.deepEqual(hooksAfter.hooks.UserPromptSubmit[0].hooks.map(h => h.command), ['echo sibling-stays']);

    // Broken hooks.json must fail BEFORE writing config.toml.
    const beforeToml = fs.readFileSync(codexToml, 'utf8');
    fs.writeFileSync(codexHooks, '{broken json');
    assert.throws(() => connectHarness('codex', {
      root: vaultRoot,
      synth: 'rowan',
      paths: { configPath: codexToml, hooksPath: codexHooks },
    }), /Failed to parse JSON/);
    assert.equal(fs.readFileSync(codexToml, 'utf8'), beforeToml);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});

test('approveLocal verifies revision markers, resumes interrupted approval, and restore pre-validates manifest and .gitignore', () => {
  const base = tempDir();
  const vaultRoot = path.join(base, 'memory');
  const backupDir = path.join(base, 'backup');
  const destFail1 = path.join(base, 'dest-no-manifest');
  const destFail2 = path.join(base, 'dest-bad-gitignore');
  const destUnverified = path.join(base, 'dest-allow-unverified');
  try {
    initialize(vaultRoot, { synth: 'rowan', owner: 'owner', saveConfig: false });
    const draft = path.join(base, 'dec.md');
    fs.writeFileSync(draft, '# Revision test\n\nVersion one body.\n');
    const v1 = approveLocal(vaultRoot, draft, { id: 'rev-test', kind: 'decision', rationale: 'v1' });

    // Conflicting pre-existing .head marker must be rejected BEFORE creating successor .md.
    const revDir = path.join(vaultRoot, 'atlas/revisions/rev-test');
    fs.mkdirSync(revDir, { recursive: true });
    const markerFile = path.join(revDir, `${v1.version}.head`);
    const succFile = path.join(revDir, `${v1.version}.md`);
    fs.writeFileSync(markerFile, 'a'.repeat(64) + '\n');

    fs.writeFileSync(draft, '# Revision test\n\nVersion two body.\n');
    assert.throws(() => approveLocal(vaultRoot, draft, {
      id: 'rev-test',
      kind: 'decision',
      rationale: 'v2',
      approvedAt: '2026-11-29T15:00:00.000Z',
    }), /different successor digest|different reviewed successor/);
    assert.equal(fs.existsSync(succFile), false);

    // Resuming an interrupted approval with matching .head digest succeeds cleanly.
    fs.unlinkSync(markerFile);
    const fixedTime = '2026-11-29T15:00:00.000Z';
    const probeVault = path.join(base, 'probe-vault');
    backupVault(vaultRoot, path.join(base, 'probe-bk'));
    restoreVault(path.join(base, 'probe-bk'), probeVault);
    const expectedV2 = approveLocal(probeVault, draft, {
      id: 'rev-test',
      kind: 'decision',
      rationale: 'v2',
      approvedAt: fixedTime,
    });
    fs.writeFileSync(markerFile, expectedV2.version + '\n');
    const resumed = approveLocal(vaultRoot, draft, {
      id: 'rev-test',
      kind: 'decision',
      rationale: 'v2',
      approvedAt: fixedTime,
    });
    assert.equal(resumed.version, expectedV2.version);
    assert.equal(checkVault(vaultRoot, true).state, 'ready');

    // Simulate crash AFTER writing <v1>.md and BEFORE writing <v1>.head:
    // health must report degraded, and retrying approveLocal with the same draft must heal .head without creating v3.
    fs.unlinkSync(markerFile);
    const degradedHealth = checkVault(vaultRoot, true);
    assert.equal(degradedHealth.state, 'degraded');
    assert.ok(degradedHealth.quarantine.some(q => /missing its \.head marker/.test(q.reason)));
    const healed = approveLocal(vaultRoot, draft, {
      id: 'rev-test',
      kind: 'decision',
      rationale: 'v2',
    });
    assert.equal(healed.version, expectedV2.version);
    assert.equal(fs.readFileSync(markerFile, 'utf8'), expectedV2.version + '\n');
    assert.equal(checkVault(vaultRoot, true).state, 'ready');

    // Restore rejects empty manifest (missing vault.json) BEFORE creating destination or leaving staging dirs behind.
    const emptyBk = path.join(base, 'empty-backup');
    const destEmpty = path.join(base, 'dest-empty-manifest');
    fs.mkdirSync(emptyBk, { mode: 0o700 });
    fs.writeFileSync(path.join(emptyBk, 'backup-manifest.json'), JSON.stringify({ schema: 1, files: {} }) + '\n');
    assert.throws(() => restoreVault(emptyBk, destEmpty), /missing required vault\.json/);
    assert.equal(fs.existsSync(destEmpty), false);
    assert.equal(fs.readdirSync(base).some(n => n.startsWith('.00restore-tmp-')), false);

    // Restore rejects tampered .gitignore BEFORE writing any destination files.
    backupVault(vaultRoot, backupDir);
    fs.appendFileSync(path.join(backupDir, '.gitignore'), '# tampered\n');
    assert.throws(() => restoreVault(backupDir, destFail2), /Checksum mismatch.*\.gitignore/);
    assert.equal(fs.existsSync(destFail2), false, 'Failed restore must not create partial destination files');

    // Restore refuses missing backup-manifest.json unless allowUnverified is set.
    fs.unlinkSync(path.join(backupDir, 'backup-manifest.json'));
    assert.throws(() => restoreVault(backupDir, destFail1), /missing backup-manifest\.json/);
    assert.equal(fs.existsSync(destFail1), false);
    const unverified = restoreVault(backupDir, destUnverified, { allowUnverified: true });
    assert.equal(unverified.state, 'restored');
    assert.equal(unverified.verified_manifest, false);

    // Restore supports destination containing only .DS_Store, direct child of /tmp, and schema-1 vault.json omitting mode.
    const compatBk = path.join(base, 'compat-backup');
    backupVault(vaultRoot, compatBk);
    const vJsonPath = path.join(compatBk, 'vault.json');
    const vJsonBytes = Buffer.from('{"schema":1}\n');
    fs.writeFileSync(vJsonPath, vJsonBytes);
    const manPath = path.join(compatBk, 'backup-manifest.json');
    const man = JSON.parse(fs.readFileSync(manPath, 'utf8'));
    man.files['vault.json'] = { sha256: hash(vJsonBytes), bytes: vJsonBytes.length };
    fs.writeFileSync(manPath, JSON.stringify(man, null, 2) + '\n');

    const dsDest = path.join(base, 'dest-ds-store');
    fs.mkdirSync(dsDest, { mode: 0o700 });
    fs.writeFileSync(path.join(dsDest, '.DS_Store'), 'mac-junk');
    const rsDs = restoreVault(compatBk, dsDest);
    assert.equal(rsDs.state, 'restored');

    if (fs.existsSync('/tmp')) {
      const directTmpDest = path.join('/tmp', `00system-direct-restore-${process.pid}-${Date.now()}`);
      try {
        const rsTmp = restoreVault(compatBk, directTmpDest);
        assert.equal(rsTmp.state, 'restored');
      } finally {
        fs.rmSync(directTmpDest, { recursive: true, force: true });
      }
    }
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
});
