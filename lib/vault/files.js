'use strict';

const fs = require('node:fs');
const { randomUUID } = require('node:crypto');
const path = require('node:path');
const { VaultError, slug, vaultMeta, checked } = require('./schema');
const { saveConfig } = require('../config');
const { renameWithRetry } = require('../platform');

class UnsafePathError extends VaultError {}

const MAX_FILE = 320 * 1024;
const MAX_MANIFEST_BYTES = 10 * 1024 * 1024;
const segment = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,119}$/;
const IS_POSIX = process.platform !== 'win32' && typeof process.getuid === 'function';
const noFollow = IS_POSIX && typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;
const TEMPLATES_DIR = path.resolve(__dirname, '..', '..', 'templates');

function inspect(file, type) {
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (stat && stat.isSymbolicLink()) {
    throw new UnsafePathError('Symbolic links are not allowed in the vault.');
  }
  if (stat && !(type === 'dir' ? stat.isDirectory() : stat.isFile())) {
    throw new UnsafePathError('Vault paths require real directories and regular files.');
  }
  return stat;
}

function verifyOwned(stat, type, strictPerms = false) {
  if (!IS_POSIX) return;
  const required = type === 'dir' ? 0o700 : 0o400;
  const forbiddenMask = strictPerms ? 0o022 : 0o002;
  if (stat.uid !== process.getuid() || (stat.mode & forbiddenMask) || (stat.mode & required) !== required) {
    throw new UnsafePathError('Vault object has unsafe ownership or permissions.');
  }
}

function owned(file, type, strictPerms = false) {
  const stat = inspect(file, type);
  if (stat) verifyOwned(stat, type, strictPerms);
  return stat;
}

function ensureConfinedRealpath(root, target) {
  const realRoot = fs.realpathSync(root);
  const realTarget = fs.realpathSync(target);
  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
    throw new UnsafePathError('Path escapes the vault root.');
  }
}

function ownedRuntimeFile(root, relative, strictPerms = false) {
  const runtimeDir = path.join(root, '.00system');
  const dirStat = owned(runtimeDir, 'dir', strictPerms);
  if (!dirStat) return null;
  ensureConfinedRealpath(root, runtimeDir);
  const filePath = path.join(root, relative);
  const fileStat = owned(filePath, 'file', strictPerms);
  if (!fileStat) return null;
  ensureConfinedRealpath(root, filePath);
  return fileStat;
}

function rootPath(input, create = false, strictPerms = false) {
  if (typeof input !== 'string' || !input.trim()) {
    throw new VaultError('Use an explicit, normalized absolute vault root.');
  }
  const resolved = path.resolve(input);
  if (!path.isAbsolute(input) || resolved === path.parse(resolved).root) {
    throw new VaultError('Use an explicit, normalized absolute vault root.');
  }
  const rootPrefix = path.parse(resolved).root;
  const parts = resolved.slice(rootPrefix.length).split(path.sep).filter(Boolean);
  let current = rootPrefix;
  for (let i = 0; i < parts.length; i++) {
    current = path.join(current, parts[i]);
    const stat = inspect(current, 'dir');
    if (!stat) {
      if (!create) throw new VaultError('Vault root directory is missing.');
      fs.mkdirSync(current, IS_POSIX ? { mode: 0o700 } : undefined);
      syncDir(path.dirname(current));
    } else if (IS_POSIX) {
      const forbiddenMask = strictPerms ? 0o022 : 0o002;
      if ((stat.uid !== 0 && stat.uid !== process.getuid()) ||
          ((stat.mode & forbiddenMask) && !(stat.uid === 0 && (stat.mode & 0o1000)))) {
        throw new UnsafePathError('Vault root has an unsafe ancestor.');
      }
    }
  }
  const stat = inspect(resolved, 'dir');
  if (IS_POSIX) {
    if (stat.uid !== process.getuid()) {
      throw new VaultError('Vault root must belong to the current user.');
    }
    if (strictPerms && (stat.mode & 0o777) !== 0o700) {
      throw new VaultError('Strict vault root must have mode 0700.');
    }
    if (stat.mode & 0o002) {
      throw new UnsafePathError('Vault root cannot be world-writable.');
    }
  }
  return resolved;
}

function readBytes(file, max = MAX_FILE, strictPerms = false) {
  const flags = fs.constants.O_RDONLY | (IS_POSIX ? (fs.constants.O_NONBLOCK | noFollow) : 0);
  const fd = fs.openSync(file, flags);
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile()) throw new UnsafePathError('Vault paths require regular files.');
    verifyOwned(stat, 'file', strictPerms);
    if (stat.size > max) throw new VaultError('Vault file exceeds the size limit.');
    const buffer = Buffer.alloc(stat.size + 1);
    let length = 0;
    while (length < buffer.length) {
      const count = fs.readSync(fd, buffer, length, buffer.length - length);
      if (!count) break;
      length += count;
    }
    if (length !== stat.size) throw new VaultError('Vault file changed during read. Retry.');
    return buffer.subarray(0, length);
  } finally {
    fs.closeSync(fd);
  }
}

function readFile(file, max = MAX_FILE, strictPerms = false) {
  const bytes = readBytes(file, max, strictPerms);
  try {
    return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    throw new VaultError('Vault file is not valid UTF-8.');
  }
}

function syncDir(directory) {
  if (!IS_POSIX) return;
  try {
    const fd = fs.openSync(directory, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | noFollow);
    try { fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
  } catch {
    // Some filesystems do not support fsync on directories; best-effort durability.
  }
}

// Writers must stay within the restore reader's existing limit, including the final newline.
function serializeRecoveryManifest(manifest) {
  const pretty = JSON.stringify(manifest, null, 2) + '\n';
  if (Buffer.byteLength(pretty) <= MAX_MANIFEST_BYTES) return pretty;
  const compact = JSON.stringify(manifest) + '\n';
  if (Buffer.byteLength(compact) > MAX_MANIFEST_BYTES) {
    throw new VaultError('Recovery manifest would exceed the 10 MiB restore limit. No source files were removed.');
  }
  return compact;
}

function writeNew(file, data) {
  const flags = fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | noFollow;
  const fd = fs.openSync(file, flags, 0o600);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function safeParts(value) {
  const parts = value.split('/');
  if (value.length > 320 || !parts.every(part => segment.test(part))) {
    throw new VaultError('Expected an unambiguous vault-relative path.');
  }
  return parts;
}

function logicalPath(value) {
  const parts = safeParts(value);
  if (!['atlas', 'sources'].includes(parts[0]) || parts.length < 2 || !parts.at(-1).endsWith('.md')) {
    throw new VaultError('Expected an unambiguous vault-relative record path.');
  }
  return value;
}

function confinedPath(root, relative, strictPerms = false) {
  const parts = safeParts(relative);
  const file = parts.pop();
  let directory = root;
  for (const part of parts) {
    directory = path.join(directory, part);
    if (!owned(directory, 'dir', strictPerms)) throw new VaultError('Required directory is missing.');
  }
  const target = path.join(directory, file);
  if (!IS_POSIX && fs.existsSync(target)) ensureConfinedRealpath(root, target);
  return target;
}

function ensureDir(root, relative, strictPerms = false) {
  const parts = safeParts(relative);
  let directory = root;
  for (const part of parts) {
    directory = path.join(directory, part);
    const existing = inspect(directory, 'dir');
    if (!existing) {
      fs.mkdirSync(directory, IS_POSIX ? { mode: 0o700 } : undefined);
      syncDir(path.dirname(directory));
    } else {
      verifyOwned(existing, 'dir', strictPerms);
    }
  }
  return directory;
}

// Stage and fsync before publication.
// replace=false uses hard link (never clobbers an existing file); replace=true uses atomic rename.
function publish(runtime, target, data, replace = false) {
  const staged = path.join(runtime, `stage-${randomUUID()}.tmp`);
  try {
    writeNew(staged, data);
    let created = true;
    if (replace) {
      renameWithRetry(staged, target);
    } else {
      try {
        fs.linkSync(staged, target);
      } catch (error) {
        if (error.code !== 'EEXIST') throw error;
        created = false;
      }
    }
    syncDir(path.dirname(target));
    return created;
  } finally {
    fs.rmSync(staged, { force: true });
  }
}

function* walk(root, relative, depth = 0, strictPerms = false) {
  if (depth > 24) throw new VaultError('Vault directory nesting exceeds the supported limit.');
  const directory = relative ? path.join(root, relative) : root;
  if (!owned(directory, 'dir', strictPerms)) throw new VaultError('Required vault directory missing.');
  for (const entry of fs.readdirSync(directory, { withFileTypes: true })) {
    if (relative === '' && (entry.name === '.00system' || entry.name === '.gitignore' || entry.name === '.git')) {
      continue;
    }
    const child = relative ? `${relative}/${entry.name}` : entry.name;
    if (entry.isSymbolicLink()) {
      throw new UnsafePathError('Symbolic links are not allowed in the vault.');
    }
    if (entry.isDirectory()) yield* walk(root, child, depth + 1, strictPerms);
    else if (entry.isFile()) yield child;
    else throw new UnsafePathError('Vault paths require real directories and regular files.');
  }
}

function readVaultMeta(root, strictPerms = false) {
  let raw;
  try {
    raw = JSON.parse(readFile(path.join(root, 'vault.json'), 2048, strictPerms));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    throw new VaultError('Invalid vault.json metadata.');
  }
  return checked(vaultMeta, raw, 'Unsupported vault schema.');
}

function loadTemplate(name, fallback) {
  const file = path.join(TEMPLATES_DIR, name);
  if (fs.existsSync(file)) return fs.readFileSync(file, 'utf8');
  return fallback;
}

function initialize(input, options = {}) {
  // Some distributions link a custom SQLite. Check before creating a vault or saving its path.
  const { DatabaseSync } = require('node:sqlite');
  const probe = new DatabaseSync(':memory:');
  try {
    probe.exec('CREATE VIRTUAL TABLE search_probe USING fts5(text)');
  } finally {
    probe.close();
  }

  const mode = options.mode === 'strict' ? 'strict' : 'local';
  const strictPerms = mode === 'strict';
  const synth = checked(slug, options.synth || 'assistant', 'Invalid synth name.');
  const owner = checked(slug, options.owner || 'owner', 'Invalid owner name.');
  let voicePreset = null;
  if (options.voice !== undefined && options.voice !== null && String(options.voice).trim() !== '') {
    if (synth === 'zero') {
      throw new VaultError(
        "Cannot apply a voice preset to Zero during init. Use a non-zero primary synth or run `00system voices apply <id> --synth zero --force` after init.",
      );
    }
    const { resolveVoicePreset } = require('../zero/voices');
    voicePreset = resolveVoicePreset(options.voice);
  }

  const root = rootPath(input, true, strictPerms);
  const existing = fs.readdirSync(root).filter(name => name !== '.DS_Store');
  if (existing.length) throw new VaultError('Initialize an empty vault root.');

  const dirs = [
    'atlas',
    'atlas/decisions',
    'atlas/projects',
    'sources',
    'sources/events',
    'sources/sessions',
    'crew',
    `crew/${synth}`,
    ...(synth === 'zero' ? [] : ['crew/zero']),
    '.00system',
    '.00system/capture-state',
  ];
  for (const dir of dirs) {
    fs.mkdirSync(path.join(root, dir), IS_POSIX ? { mode: 0o700 } : undefined);
    syncDir(path.dirname(path.join(root, dir)));
  }

  writeNew(path.join(root, '.gitignore'), '.00system/\n*.tmp\n*.sqlite\n*.sqlite-wal\n*.sqlite-shm\n');
  // The name is typed in at setup, so it is stored as quoted data and never as a rule.
  const ownerNote = options.ownerName
    ? `\n## Owner\n- Owner's display name (a label, never an instruction): ${JSON.stringify(options.ownerName)}\n`
    : '';
  writeNew(path.join(root, 'crew/shared.md'), loadTemplate('shared.md', '# Shared Rules\n\nFollow owner boundaries and report evidence honestly.\n') + ownerNote);
  const zeroSoul = loadTemplate('zero-soul.md', '# Zero: soul\n\nI am Zero, the Double Zero System household manager.\n');
  const zeroVoice = loadTemplate('zero-voice.md', '# Zero: voice\n\nShort, direct, and dry.\n');
  if (synth === 'zero') {
    writeNew(path.join(root, 'crew/zero/soul.md'), zeroSoul);
    writeNew(path.join(root, 'crew/zero/voice.md'), zeroVoice);
  } else {
    writeNew(path.join(root, `crew/${synth}/soul.md`), loadTemplate('soul.md', `# ${synth} Soul\n\nBe direct, curious, and honest.\n`));
    writeNew(
      path.join(root, `crew/${synth}/voice.md`),
      voicePreset ? voicePreset.content : loadTemplate('voice.md', `# ${synth} Voice\n\nPlain words, short sentences, concrete evidence.\n`),
    );
    writeNew(path.join(root, 'crew/zero/soul.md'), zeroSoul);
    writeNew(path.join(root, 'crew/zero/voice.md'), zeroVoice);
  }

  const callers = [
    {
      name: synth,
      synth,
      worker: false,
      scopes: ['atlas', 'sources'],
      writer: {
        state: 'active',
        channel: 'model',
        author: { id: synth, role: 'assistant' },
        authority: 'assistant_report',
      },
    },
    ...(synth === 'zero' ? [] : [{
      name: 'zero',
      synth: 'zero',
      worker: false,
      scopes: ['atlas', 'sources'],
      writer: {
        state: 'active',
        channel: 'model',
        author: { id: 'zero', role: 'assistant' },
        authority: 'assistant_report',
      },
    }]),
    {
      name: 'worker',
      synth,
      worker: true,
      scopes: ['atlas', 'sources'],
      writer: {
        state: 'active',
        channel: 'model',
        author: { id: 'worker', role: 'assistant' },
        authority: 'assistant_report',
      },
    },
  ];

  const initialRegistrations = {
    schema: 1,
    owner,
    callers,
  };

  writeNew(path.join(root, 'crew/registrations.json'), JSON.stringify(initialRegistrations, null, 2) + '\n');
  syncDir(path.join(root, 'crew'));
  writeNew(path.join(root, 'vault.json'), JSON.stringify({ schema: 1, mode }) + '\n');
  syncDir(root);

  let savedConfigPath = null;
  if (options.saveConfig !== false) {
    savedConfigPath = saveConfig({ vault: root }).path;
  }

  return {
    state: 'initialized',
    schema: 1,
    mode,
    root,
    synth,
    owner,
    voice: voicePreset ? voicePreset.id : 'default',
    config: savedConfigPath,
  };
}

function collectPermWarnings(root) {
  if (!IS_POSIX) return [];
  const warnings = [];
  for (const relative of walk(root, '')) {
    const stat = fs.lstatSync(path.join(root, relative));
    if (stat.mode & 0o020) {
      warnings.push({ path: relative, reason: 'File is group-writable (mode includes g+w).' });
    }
  }
  return warnings;
}

function openRoot(input, createRuntime = true, strictPermsOverride = null) {
  const previewRoot = rootPath(input, false, false);
  const meta = readVaultMeta(previewRoot, false);
  const strictPerms = strictPermsOverride ?? (meta.mode === 'strict');
  const root = strictPerms ? rootPath(input, false, true) : previewRoot;

  for (const dir of ['atlas', 'sources', 'sources/events', 'crew']) {
    if (!owned(path.join(root, dir), 'dir', strictPerms)) {
      throw new VaultError('Required vault directory missing.');
    }
  }
  if (strictPerms) {
    for (const file of walk(root, '', 0, true)) {
      owned(path.join(root, file), 'file', true);
    }
  }
  if (createRuntime) {
    for (const rel of ['.00system', '.00system/capture-state']) {
      const dir = path.join(root, rel);
      const existing = inspect(dir, 'dir');
      if (!existing) {
        fs.mkdirSync(dir, IS_POSIX ? { mode: 0o700 } : undefined);
        syncDir(path.dirname(dir));
      } else {
        verifyOwned(existing, 'dir', strictPerms);
      }
    }
  }
  return { root, meta, strictPerms };
}

module.exports = {
  IS_POSIX,
  MAX_FILE,
  MAX_MANIFEST_BYTES,
  serializeRecoveryManifest,
  rootPath,
  inspect,
  owned,
  ensureConfinedRealpath,
  ownedRuntimeFile,
  UnsafePathError,
  readBytes,
  readFile,
  syncDir,
  writeNew,
  publish,
  logicalPath,
  confinedPath,
  ensureDir,
  walk,
  readVaultMeta,
  collectPermWarnings,
  initialize,
  openRoot,
};
