'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { VaultError, hash, registrations, vaultMeta: vaultMetaSchema, checked } = require('./schema');
const {
  IS_POSIX, openRoot, rootPath, ensureDir, walk, readBytes, readFile, writeNew, syncDir,
  MAX_MANIFEST_BYTES, serializeRecoveryManifest,
} = require('./files');
const { checkVault } = require('./store');

const MANIFEST_NAME = 'backup-manifest.json';

function backupVault(rootInput, outInput) {
  const { root, meta, strictPerms } = openRoot(rootInput, false);
  const outRoot = rootPath(path.resolve(outInput), true, false);
  const nested = (a, b) => a === b || a.startsWith(b + path.sep);
  if (nested(root, outRoot) || nested(outRoot, root)) {
    throw new VaultError('Backup output directory must be outside the vault root.');
  }
  const existing = fs.readdirSync(outRoot).filter(n => n !== '.DS_Store');
  if (existing.length) throw new VaultError('Backup destination directory must be empty.');

  // Empty vaults also need the directory skeleton for a read-only audit.
  for (const dir of ['atlas', 'atlas/projects', 'atlas/decisions', 'sources', 'sources/events', 'sources/sessions', 'crew']) {
    ensureDir(outRoot, dir, false);
  }
  const files = {};
  let totalBytes = 0;

  for (const relative of walk(root, '', 0, strictPerms)) {
    const bytes = readBytes(path.join(root, relative), 10 * 1024 * 1024, strictPerms);
    const parentRel = path.dirname(relative);
    if (parentRel && parentRel !== '.') ensureDir(outRoot, parentRel, false);
    writeNew(path.join(outRoot, relative), bytes);
    files[relative] = { sha256: hash(bytes), bytes: bytes.length };
    totalBytes += bytes.length;
  }

  const giSrc = path.join(root, '.gitignore');
  if (fs.existsSync(giSrc) && fs.lstatSync(giSrc).isFile()) {
    const giBytes = readBytes(giSrc, 64 * 1024, strictPerms);
    writeNew(path.join(outRoot, '.gitignore'), giBytes);
    files['.gitignore'] = { sha256: hash(giBytes), bytes: giBytes.length };
    totalBytes += giBytes.length;
  }

  const manifest = {
    schema: 1,
    created_at: new Date().toISOString(),
    vault_mode: meta.mode,
    file_count: Object.keys(files).length,
    total_bytes: totalBytes,
    files,
  };
  writeNew(path.join(outRoot, MANIFEST_NAME), serializeRecoveryManifest(manifest));
  syncDir(outRoot);

  return {
    state: 'backed_up',
    source: root,
    output: outRoot,
    file_count: manifest.file_count,
    total_bytes: totalBytes,
    manifest: path.join(outRoot, MANIFEST_NAME),
  };
}

function validateVaultSkeletonInBackup(fromRoot, seenRel) {
  if (!seenRel.has('vault.json')) {
    throw new VaultError('Backup is missing required vault.json metadata.');
  }
  let rawVaultMeta;
  try {
    rawVaultMeta = JSON.parse(readFile(path.join(fromRoot, 'vault.json'), 64 * 1024, false));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('Backup vault.json is malformed.');
  }
  const parsedVaultMeta = checked(vaultMetaSchema, rawVaultMeta, 'Backup vault.json has unsupported schema or mode.');

  if (!seenRel.has('crew/registrations.json')) {
    throw new VaultError('Backup is missing required crew/registrations.json.');
  }
  let regJson;
  try {
    regJson = JSON.parse(readFile(path.join(fromRoot, 'crew/registrations.json'), 512 * 1024, false));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('Backup crew/registrations.json is malformed.');
  }
  checked(registrations, regJson, 'Backup crew/registrations.json failed schema validation.');
  return parsedVaultMeta;
}

function verifyBackup(fromInput, options = {}) {
  const fromRoot = rootPath(path.resolve(fromInput), false, false);
  const manifestPath = path.join(fromRoot, MANIFEST_NAME);
  let manifest = null;
  if (fs.existsSync(manifestPath)) {
    manifest = JSON.parse(readFile(manifestPath, MAX_MANIFEST_BYTES, false));
    if (manifest.schema !== 1 || !manifest.files || typeof manifest.files !== 'object') {
      throw new VaultError('Invalid backup-manifest.json.');
    }
  } else if (!options.allowUnverified) {
    throw new VaultError('Backup is missing backup-manifest.json. Pass --allow-unverified to restore without checksum verification.');
  }

  // Pass 1 (O(1) memory per file): stream-verify every checksum and required vault skeleton BEFORE touching destination.
  const verifiedPaths = [];
  const seenRel = new Set();

  for (const relative of walk(fromRoot, '', 0, false)) {
    if (relative === MANIFEST_NAME) continue;
    const bytes = readBytes(path.join(fromRoot, relative), 10 * 1024 * 1024, false);
    if (manifest) {
      const expected = manifest.files[relative];
      if (!expected) throw new VaultError(`Unexpected file not listed in backup manifest: ${relative}`);
      if (hash(bytes) !== expected.sha256) {
        throw new VaultError(`Checksum mismatch during restore: ${relative}`);
      }
    }
    verifiedPaths.push(relative);
    seenRel.add(relative);
  }

  const giFrom = path.join(fromRoot, '.gitignore');
  let hasGitignore = false;
  if (fs.existsSync(giFrom)) {
    if (!fs.lstatSync(giFrom).isFile()) throw new VaultError('Backup .gitignore must be a regular file.');
    const giBytes = readBytes(giFrom, 64 * 1024, false);
    if (manifest) {
      const expected = manifest.files['.gitignore'];
      if (!expected) throw new VaultError('Unexpected .gitignore not listed in backup manifest.');
      if (hash(giBytes) !== expected.sha256) {
        throw new VaultError('Checksum mismatch during restore: .gitignore');
      }
    }
    hasGitignore = true;
    seenRel.add('.gitignore');
  }

  if (manifest) {
    for (const expectedRel of Object.keys(manifest.files)) {
      if (!seenRel.has(expectedRel)) {
        throw new VaultError(`Backup is missing file listed in manifest: ${expectedRel}`);
      }
    }
  }

  validateVaultSkeletonInBackup(fromRoot, seenRel);

  return { manifest, verifiedPaths, hasGitignore, giFrom };
}

function restoreVault(fromInput, targetInput, options = {}) {
  const fromRoot = rootPath(path.resolve(fromInput), false, false);
  const targetAbs = path.resolve(targetInput);
  const nested = (a, b) => a === b || a.startsWith(b + path.sep);
  if (nested(fromRoot, targetAbs) || nested(targetAbs, fromRoot)) {
    throw new VaultError('Restore destination must be separate from the backup directory.');
  }
  let targetExisted = false;
  if (fs.existsSync(targetAbs)) {
    const stat = fs.lstatSync(targetAbs);
    if (!stat.isDirectory()) throw new VaultError('Restore destination must be a directory.');
    const existing = fs.readdirSync(targetAbs).filter(n => n !== '.DS_Store');
    if (existing.length) throw new VaultError('Restore destination directory must be empty.');
    targetExisted = true;
  }

  const { manifest, verifiedPaths, hasGitignore, giFrom } = verifyBackup(fromRoot, options);

  // Pass 2: stage into a private sibling directory (validating ancestors like sticky /tmp via rootPath on stagingAbs),
  // re-verify checksums on copy, validate via checkVault, then atomically publish.
  const parentDir = path.dirname(targetAbs);
  const stagingAbs = path.join(parentDir, `.00restore-tmp-${randomUUID().slice(0, 12)}`);
  const stagingRoot = rootPath(stagingAbs, true, false);

  let promoted = false;
  try {
    for (const relative of verifiedPaths) {
      const bytes = readBytes(path.join(fromRoot, relative), 10 * 1024 * 1024, false);
      if (manifest && hash(bytes) !== manifest.files[relative].sha256) {
        throw new VaultError(`Backup file changed during restore: ${relative}`);
      }
      const parentRel = path.dirname(relative);
      if (parentRel && parentRel !== '.') ensureDir(stagingRoot, parentRel, false);
      writeNew(path.join(stagingRoot, relative), bytes);
    }

    for (const dir of ['atlas', 'atlas/decisions', 'atlas/projects', 'sources', 'sources/events', 'sources/sessions', 'crew']) {
      ensureDir(stagingRoot, dir, false);
    }
    for (const rel of ['.00system', '.00system/capture-state']) {
      const abs = path.join(stagingRoot, rel);
      if (!fs.existsSync(abs)) fs.mkdirSync(abs, IS_POSIX ? { mode: 0o700 } : undefined);
    }

    const giTarget = path.join(stagingRoot, '.gitignore');
    if (hasGitignore) {
      const giBytes = readBytes(giFrom, 64 * 1024, false);
      if (manifest && hash(giBytes) !== manifest.files['.gitignore'].sha256) {
        throw new VaultError('Backup .gitignore changed during restore.');
      }
      writeNew(giTarget, giBytes);
    } else {
      writeNew(giTarget, '.00system/\n*.tmp\n*.sqlite\n*.sqlite-wal\n*.sqlite-shm\n');
    }

    if (IS_POSIX) {
      try { fs.chmodSync(stagingRoot, 0o700); } catch { /* ignore */ }
    }
    syncDir(stagingRoot);

    const health = checkVault(stagingRoot, true);

    if (targetExisted) {
      const remaining = fs.readdirSync(targetAbs);
      if (remaining.some(name => name !== '.DS_Store')) {
        throw new VaultError('Restore destination directory is no longer empty.');
      }
      if (remaining.includes('.DS_Store')) {
        fs.rmSync(path.join(targetAbs, '.DS_Store'), { force: true });
      }
      fs.rmdirSync(targetAbs);
    }
    fs.renameSync(stagingRoot, targetAbs);
    promoted = true;
    syncDir(parentDir);

    return {
      state: health.state === 'ready' ? 'restored' : 'degraded',
      from: fromRoot,
      root: targetAbs,
      files_restored: verifiedPaths.length + (hasGitignore ? 1 : 0),
      verified_manifest: Boolean(manifest),
      records: health.records,
      quarantine: health.quarantine,
      issues: health.issues,
    };
  } finally {
    if (!promoted) {
      fs.rmSync(stagingAbs, { recursive: true, force: true });
    }
  }
}

module.exports = { backupVault, restoreVault, verifyBackup };
