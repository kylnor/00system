'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { initialize, serializeRecoveryManifest } = require('../lib/vault/files');
const { backupVault, restoreVault, verifyBackup } = require('../lib/vault/backup');

test('recovery manifests keep normal formatting and fit the existing UTF-8 byte limit', () => {
  assert.equal(serializeRecoveryManifest({ files: {} }), '{\n  "files": {}\n}\n');
  // The compact JSON envelope and its final newline take 12 bytes. Each é takes two.
  const data = 'é'.repeat((10 * 1024 * 1024 - 12) / 2);
  const encoded = serializeRecoveryManifest({ data });
  assert.equal(Buffer.byteLength(encoded), 10 * 1024 * 1024);
  assert.equal(JSON.parse(encoded).data, data);
  assert.throws(() => serializeRecoveryManifest({ data: data + 'x' }), /manifest.*10 MiB/i);
});

test('restore accepts an exact-limit manifest and rejects one byte more before publishing', t => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'recovery-limit-'));
  t.after(() => fs.rmSync(home, { recursive: true, force: true }));
  const root = path.join(home, 'source');
  const out = path.join(home, 'snapshot');
  initialize(root, { synth: 'assistant', owner: 'owner', saveConfig: false });
  const { manifest } = backupVault(root, out);
  const size = fs.statSync(manifest).size;
  fs.appendFileSync(manifest, ' '.repeat(10 * 1024 * 1024 - size));
  assert.equal(restoreVault(out, path.join(home, 'accepted')).state, 'restored');
  fs.appendFileSync(manifest, ' ');
  const refused = path.join(home, 'refused');
  assert.throws(() => verifyBackup(out), /size limit/);
  assert.throws(() => restoreVault(out, refused), /size limit/);
  assert.equal(fs.existsSync(refused), false);
});
