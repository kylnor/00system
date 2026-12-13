'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');
const { initialize } = require('../lib/vault/files');
const { runRounds } = require('../lib/zero/rounds');
const { backupVault } = require('../lib/vault/backup');

test('status distinguishes missing, unchecked, drift, invalid, and audited without silently accepting drift', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'status-'));
  const root = path.join(home, 'vault');
  const backup = path.join(home, 'backup');
  function run(code, ...args) {
    const result = spawnSync(process.execPath, [path.resolve(__dirname, '../index.js'), 'status', '--json', ...args], {
      env: { HOME: home, USERPROFILE: home, ZEROSYSTEM_CONFIG: path.join(home, 'config.json'), PATH: process.env.PATH },
      encoding: 'utf8',
    });
    assert.equal(result.status, code, result.stderr);
    return JSON.parse(result.stdout);
  }
  try {
    assert.equal(run(2).state, 'unconfigured');
    initialize(root, { owner: 'owner', synth: 'assistant', saveConfig: false });
    const fresh = run(0, '--root', root);
    assert.equal(fresh.memory.records, 0);
    assert.equal(fresh.rounds.state, 'unknown');
    assert.equal(fresh.backup, 'unknown');
    assert.equal(fresh.gateway, 'not_probed');
    assert.equal(fresh.harnesses.every(h => h.state === 'not_detected'), true);
    fs.writeFileSync(path.join(home, '.claude.json'), '{broken');
    assert.equal(run(2, '--root', root).harnesses.find(h => h.harness === 'claude').state, 'invalid_config');
    fs.unlinkSync(path.join(home, '.claude.json'));
    runRounds(root);
    backupVault(root, backup);
    const checked = run(0, '--root', root, '--backup', backup);
    assert.equal(checked.backup, 'consistent');
    assert.equal(checked.rounds.state, 'no_open_report');
    fs.appendFileSync(path.join(backup, 'crew/shared.md'), 'bad checksum');
    const invalid = spawnSync(process.execPath, [path.resolve(__dirname, '../index.js'),
      'status', '--root', root, '--backup', backup], { encoding: 'utf8' });
    assert.equal(invalid.status, 1);
    assert.match(invalid.stderr, /Backup verification failed/);
    fs.appendFileSync(path.join(root, 'crew/shared.md'), '\nEdited by synthetic fixture.\n');
    assert.equal(runRounds(root).state, 'drift');
    const report = path.join(root, '.00system/rounds-report.json');
    const before = fs.readFileSync(report);
    const drift = run(2, '--root', root);
    assert.equal(drift.rounds.state, 'drift');
    assert.ok(drift.rounds.count > 0);
    assert.deepEqual(fs.readFileSync(report), before);
    assert.ok(!JSON.stringify(drift).includes('shared.md'));
    fs.writeFileSync(report, 'invalid');
    assert.equal(run(2, '--root', root).rounds.state, 'invalid');
  } finally { fs.rmSync(home, { recursive: true, force: true }); }
});
