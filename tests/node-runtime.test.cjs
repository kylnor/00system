'use strict';

const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { spawnSync } = require('node:child_process');

function run(t, version, simulateMissingFts = false) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), '00system-node-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const root = path.join(home, 'vault');
  const config = path.join(home, 'config.json');
  const shim = path.join(home, 'node.cjs');
  fs.writeFileSync(shim, `
    Object.defineProperty(process.versions, 'node', { value: ${JSON.stringify(version)} });
    if (${simulateMissingFts}) {
      const sqlite = require('node:sqlite');
      sqlite.DatabaseSync = class extends sqlite.DatabaseSync {
        exec(sql) {
          if (/using fts5/i.test(sql)) {
            throw Object.assign(new Error('no such module: fts5'), { code: 'ERR_SQLITE_ERROR' });
          }
          return super.exec(sql);
        }
      };
    }
  `);
  const result = spawnSync(process.execPath, [
    '--require', shim, path.join(__dirname, '../index.js'), 'init', '--root', root,
  ], { cwd: home, env: { HOME: home, USERPROFILE: home, PATH: process.env.PATH, ZEROSYSTEM_CONFIG: config },
    encoding: 'utf8', timeout: 15_000 });
  return { result, root, config };
}

test('unsupported Node lines fail before vault creation and identify the supported versions', (t) => {
  for (const version of ['20.19.0', '22.13.0', '22.15.1', '23.11.1']) {
    const { result, root, config } = run(t, version);
    assert.equal(result.status, 1, version);
    assert.match(result.stderr, /22\.16.*24.*FTS5/);
    assert.ok(result.stderr.includes(version));
    assert.equal(result.stdout, '');
    assert.ok(!fs.existsSync(root) && !fs.existsSync(config));
  }
});

test('the first supported Node 22 and 24 releases permit initialization', (t) => {
  for (const version of ['22.16.0', '24.0.0']) {
    const { result, root, config } = run(t, version);
    assert.equal(result.status, 0, result.stderr);
    assert.ok(fs.existsSync(path.join(root, 'vault.json')) && fs.existsSync(config));
  }
});

test('a custom Node build without FTS5 fails before creating the vault or pointing at it', (t) => {
  const { result, root, config } = run(t, '24.0.0', true);
  assert.equal(result.status, 1);
  assert.match(result.stderr, /Node.*FTS5/);
  assert.equal(result.stdout, '');
  assert.ok(!fs.existsSync(root) && !fs.existsSync(config));
});
