'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash, timingSafeEqual } = require('node:crypto');

const REPORT_SCHEMA_VERSION = 3;
const POLICY_VERSION = 'lab-policy-v1';
const TREE_HASH_VERSION = 'tree-v1';
const RECEIPT_VERSION = 'labv1';

const DEFAULT_MAX_ENTRIES = 20_000;
const DEFAULT_MAX_DIRS = 5_000;
const DEFAULT_MAX_DEPTH = 32;
const DEFAULT_MAX_BYTES = 512 * 1024 * 1024;
const READ_CHUNK_BYTES = 65_536;

const SHA256_HEX_RE = /^[0-9a-f]{64}$/;
const GIT_OID_RE = /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/;
const RECEIPT_RE = /^labv1:sha256:[0-9a-f]{64}$/;
const VALID_SOURCE_TYPES = new Set(['directory', 'archive', 'git_url']);
const VALID_ARCHIVE_FORMATS = new Set(['zip', 'tar']);
const SLASH_BUF = Buffer.from('/');

const TREE_ERROR_DIAGNOSTICS = {
  tree_root_invalid: 'Lab content hashing failed: staged root is not a regular directory.',
  tree_symlink_refused: 'Lab content hashing failed: symbolic link refused in staged tree.',
  tree_special_file_refused: 'Lab content hashing failed: special or non-regular file refused in staged tree.',
  tree_ambiguous_path: 'Lab content hashing failed: ambiguous or invalid path in staged tree.',
  tree_entry_limit: 'Lab content hashing failed: staged tree exceeds maximum entry count.',
  tree_dir_limit: 'Lab content hashing failed: staged tree exceeds maximum directory count.',
  tree_depth_limit: 'Lab content hashing failed: staged tree exceeds maximum directory depth.',
  tree_size_limit: 'Lab content hashing failed: staged tree exceeds maximum byte size.',
  tree_read_race: 'Lab content hashing failed: file changed concurrently while hashing.',
  tree_io_error: 'Lab content hashing failed: staged tree entry could not be read.',
};

const TREE_LIMIT_ERROR_CODES = new Set([
  'tree_entry_limit',
  'tree_dir_limit',
  'tree_depth_limit',
  'tree_size_limit',
]);

const TREE_LIMIT_GAP_REASONS = {
  tree_entry_limit: 'Canonical content snapshot exceeded maximum entry count; no content identity or receipt issued.',
  tree_dir_limit: 'Canonical content snapshot exceeded maximum directory count; no content identity or receipt issued.',
  tree_depth_limit: 'Canonical content snapshot exceeded maximum directory depth; no content identity or receipt issued.',
  tree_size_limit: 'Canonical content snapshot exceeded maximum byte size; no content identity or receipt issued.',
};

function isTreeLimitErrorCode(code) {
  return typeof code === 'string' && TREE_LIMIT_ERROR_CODES.has(code);
}

class IdentityError extends Error {
  constructor(code, message) {
    super(message || TREE_ERROR_DIAGNOSTICS[code] || 'Lab content identity verification failed.');
    this.name = 'IdentityError';
    this.code = code;
  }
}

function isValidSha256Hex(value) {
  return typeof value === 'string' && SHA256_HEX_RE.test(value);
}

function isValidGitOid(value) {
  return typeof value === 'string' && GIT_OID_RE.test(value);
}

function isValidReceipt(value) {
  return typeof value === 'string' && RECEIPT_RE.test(value);
}

function receiptsEqual(a, b) {
  if (!isValidReceipt(a) || !isValidReceipt(b)) return false;
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function validateComponentName(nameBuf) {
  if (!Buffer.isBuffer(nameBuf) || nameBuf.length === 0) return null;
  if (nameBuf.includes(0) || nameBuf.includes(0x2f) || nameBuf.includes(0x5c)) {
    return null;
  }
  const nameStr = nameBuf.toString('utf8');
  if (nameStr === '.' || nameStr === '..' || !Buffer.from(nameStr, 'utf8').equals(nameBuf)) {
    return null;
  }
  return nameStr;
}

function sameFileStat(a, b) {
  return (
    a.dev === b.dev &&
    a.ino === b.ino &&
    a.mode === b.mode &&
    a.nlink === b.nlink &&
    a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ctimeNs === b.ctimeNs
  );
}

function hashFileDescriptor(absPath, remainingBytes) {
  const openFlags = fs.constants.O_RDONLY
    | (fs.constants.O_NOFOLLOW || 0)
    | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(absPath, openFlags);
  } catch (err) {
    if (err && err.code === 'ELOOP') {
      throw new IdentityError('tree_symlink_refused');
    }
    throw new IdentityError('tree_io_error');
  }

  try {
    let stBefore;
    try {
      stBefore = fs.fstatSync(fd, { bigint: true });
    } catch {
      throw new IdentityError('tree_io_error');
    }
    if (!stBefore.isFile()) {
      throw new IdentityError('tree_special_file_refused');
    }
    if (stBefore.size < 0n || stBefore.size > BigInt(remainingBytes)) {
      throw new IdentityError('tree_size_limit');
    }

    const fileHash = createHash('sha256');
    const chunk = Buffer.allocUnsafe(READ_CHUNK_BYTES);
    let bytesRead = 0;

    while (true) {
      let n;
      try {
        n = fs.readSync(fd, chunk, 0, READ_CHUNK_BYTES, bytesRead);
      } catch {
        throw new IdentityError('tree_io_error');
      }
      if (n === 0) break;
      bytesRead += n;
      if (bytesRead > remainingBytes) {
        throw new IdentityError('tree_size_limit');
      }
      fileHash.update(n === READ_CHUNK_BYTES ? chunk : chunk.subarray(0, n));
    }

    if (BigInt(bytesRead) !== stBefore.size) {
      throw new IdentityError('tree_read_race');
    }

    let stAfter;
    try {
      stAfter = fs.fstatSync(fd, { bigint: true });
    } catch {
      throw new IdentityError('tree_io_error');
    }
    if (!sameFileStat(stBefore, stAfter)) {
      throw new IdentityError('tree_read_race');
    }

    return {
      execBit: (Number(stBefore.mode) & 0o111) ? '1' : '0',
      size: bytesRead,
      sha256: fileHash.digest('hex'),
    };
  } finally {
    try { fs.closeSync(fd); } catch { /* ignore */ }
  }
}

function hashCanonicalTree(rootDir, options = {}) {
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const maxDirs = options.maxDirs ?? DEFAULT_MAX_DIRS;
  const maxDepth = options.maxDepth ?? DEFAULT_MAX_DEPTH;
  const maxBytes = options.maxBytes ?? DEFAULT_MAX_BYTES;
  const excludeRootGit = Boolean(options.excludeRootGit);

  const rootAbs = path.resolve(rootDir);
  let rootStat;
  try {
    rootStat = fs.lstatSync(rootAbs);
  } catch {
    throw new IdentityError('tree_root_invalid');
  }
  if (!rootStat.isDirectory() || rootStat.isSymbolicLink()) {
    throw new IdentityError('tree_root_invalid');
  }

  const records = [];
  let entryCount = 0;
  let dirCount = 0;
  let fileCount = 0;
  let emptyDirCount = 0;

  function walk(absDir, relPrefixBuf, depth) {
    if (depth > maxDepth) {
      throw new IdentityError('tree_depth_limit');
    }

    let handle;
    try {
      handle = fs.opendirSync(absDir, { encoding: 'buffer' });
    } catch {
      throw new IdentityError('tree_io_error');
    }

    const batch = [];
    try {
      while (true) {
        let dirent;
        try {
          dirent = handle.readSync();
        } catch {
          throw new IdentityError('tree_io_error');
        }
        if (!dirent) break;

        const nameBuf = Buffer.isBuffer(dirent.name) ? dirent.name : Buffer.from(dirent.name, 'utf8');
        const nameStr = validateComponentName(nameBuf);
        if (nameStr === null) {
          throw new IdentityError('tree_ambiguous_path');
        }

        if (excludeRootGit && depth === 1 && nameStr === '.git') {
          continue;
        }

        if (++entryCount > maxEntries) {
          throw new IdentityError('tree_entry_limit');
        }

        const relBuf = relPrefixBuf.length
          ? Buffer.concat([relPrefixBuf, SLASH_BUF, nameBuf])
          : nameBuf;
        batch.push({ nameBuf, nameStr, relBuf, dirent });
      }
    } finally {
      try { handle.closeSync(); } catch { /* ignore */ }
    }

    batch.sort((a, b) => Buffer.compare(a.nameBuf, b.nameBuf));

    for (let i = 0; i < batch.length; i++) {
      if (i > 0 && Buffer.compare(batch[i - 1].nameBuf, batch[i].nameBuf) === 0) {
        throw new IdentityError('tree_ambiguous_path');
      }
      const item = batch[i];
      const absChild = path.join(absDir, item.nameStr);

      if (item.dirent.isSymbolicLink()) {
        throw new IdentityError('tree_symlink_refused');
      }
      let childStat;
      try {
        childStat = fs.lstatSync(absChild);
      } catch {
        throw new IdentityError('tree_io_error');
      }
      if (childStat.isSymbolicLink()) {
        throw new IdentityError('tree_symlink_refused');
      }
      if (childStat.isDirectory()) {
        if (++dirCount > maxDirs) {
          throw new IdentityError('tree_dir_limit');
        }
        const rec = { type: 'dir', relBuf: item.relBuf, absPath: absChild, empty: false };
        records.push(rec);
        const childCount = walk(absChild, item.relBuf, depth + 1);
        if (childCount === 0) {
          rec.empty = true;
          emptyDirCount++;
        }
        continue;
      }
      if (childStat.isFile()) {
        fileCount++;
        records.push({ type: 'file', relBuf: item.relBuf, absPath: absChild });
        continue;
      }
      throw new IdentityError('tree_special_file_refused');
    }

    return batch.length;
  }

  walk(rootAbs, Buffer.alloc(0), 1);

  // Global byte-sorted order over full unambiguous relative paths.
  records.sort((a, b) => Buffer.compare(a.relBuf, b.relBuf));

  const treeHash = createHash('sha256');
  treeHash.update('00system-lab-tree\0v1\0');

  let totalBytes = 0;
  for (let i = 0; i < records.length; i++) {
    const rec = records[i];
    if (i > 0 && Buffer.compare(records[i - 1].relBuf, rec.relBuf) === 0) {
      throw new IdentityError('tree_ambiguous_path');
    }
    if (rec.type === 'dir') {
      treeHash.update('D\0');
      treeHash.update(rec.empty ? '1\0' : '0\0');
      treeHash.update(`${rec.relBuf.length}\0`);
      treeHash.update(rec.relBuf);
      treeHash.update('\0');
    } else {
      const hashed = hashFileDescriptor(rec.absPath, maxBytes - totalBytes);
      totalBytes += hashed.size;
      treeHash.update('F\0');
      treeHash.update(`${rec.relBuf.length}\0`);
      treeHash.update(rec.relBuf);
      treeHash.update('\0');
      treeHash.update(`${hashed.execBit}\0`);
      treeHash.update(`${hashed.size}\0`);
      treeHash.update(`${hashed.sha256}\0`);
    }
  }

  treeHash.update(`END\0${records.length}\0${totalBytes}\0`);

  return {
    tree_version: TREE_HASH_VERSION,
    tree_sha256: treeHash.digest('hex'),
    files: fileCount,
    dirs: dirCount,
    empty_dirs: emptyDirCount,
    total_bytes: totalBytes,
  };
}

function validateSourceMeta(sourceMeta) {
  if (!sourceMeta || typeof sourceMeta !== 'object' || !VALID_SOURCE_TYPES.has(sourceMeta.source_type)) {
    throw new IdentityError('invalid_source_type', 'Invalid Lab source type for content identity.');
  }
  if (sourceMeta.source_type === 'archive') {
    if (!VALID_ARCHIVE_FORMATS.has(sourceMeta.archive_format)) {
      throw new IdentityError('invalid_archive_identity', 'Invalid archive format for content identity.');
    }
    if (!isValidSha256Hex(sourceMeta.archive_sha256)) {
      throw new IdentityError('invalid_archive_identity', 'Invalid archive SHA-256 for content identity.');
    }
    if (!Number.isSafeInteger(sourceMeta.archive_bytes) || sourceMeta.archive_bytes < 0) {
      throw new IdentityError('invalid_archive_identity', 'Invalid archive byte length for content identity.');
    }
    return {
      source_type: 'archive',
      archive_format: sourceMeta.archive_format,
      archive_sha256: sourceMeta.archive_sha256,
      archive_bytes: sourceMeta.archive_bytes,
    };
  }
  if (sourceMeta.source_type === 'git_url') {
    if (!isValidGitOid(sourceMeta.git_commit) || !isValidGitOid(sourceMeta.git_tree)) {
      throw new IdentityError('invalid_git_identity', 'Invalid Git commit or tree SHA for content identity.');
    }
    return {
      source_type: 'git_url',
      git_commit: sourceMeta.git_commit,
      git_tree: sourceMeta.git_tree,
    };
  }
  return { source_type: 'directory' };
}

function buildContentIdentity(sourceMeta, tree) {
  const validSource = validateSourceMeta(sourceMeta);
  if (!tree || tree.tree_version !== TREE_HASH_VERSION || !isValidSha256Hex(tree.tree_sha256)) {
    throw new IdentityError('invalid_tree_identity', 'Missing or invalid canonical tree digest.');
  }
  for (const field of ['files', 'dirs', 'empty_dirs', 'total_bytes']) {
    if (!Number.isSafeInteger(tree[field]) || tree[field] < 0) {
      throw new IdentityError('invalid_tree_identity', 'Invalid canonical tree counters.');
    }
  }

  const base = {
    source_type: validSource.source_type,
    tree_version: tree.tree_version,
    tree_sha256: tree.tree_sha256,
    files: tree.files,
    dirs: tree.dirs,
    empty_dirs: tree.empty_dirs,
    total_bytes: tree.total_bytes,
  };

  if (validSource.source_type === 'archive') {
    return {
      source_type: 'archive',
      archive_format: validSource.archive_format,
      archive_sha256: validSource.archive_sha256,
      archive_bytes: validSource.archive_bytes,
      tree_version: base.tree_version,
      tree_sha256: base.tree_sha256,
      files: base.files,
      dirs: base.dirs,
      empty_dirs: base.empty_dirs,
      total_bytes: base.total_bytes,
    };
  }

  if (validSource.source_type === 'git_url') {
    return {
      source_type: 'git_url',
      git_commit: validSource.git_commit,
      git_tree: validSource.git_tree,
      tree_version: base.tree_version,
      tree_sha256: base.tree_sha256,
      files: base.files,
      dirs: base.dirs,
      empty_dirs: base.empty_dirs,
      total_bytes: base.total_bytes,
    };
  }

  return base;
}

function sanitizeContentIdentity(ci) {
  if (!ci || typeof ci !== 'object') return null;
  try {
    return buildContentIdentity(ci, ci);
  } catch {
    return null;
  }
}

function computeReceipt(contentIdentity, policyVersion = POLICY_VERSION) {
  const ci = sanitizeContentIdentity(contentIdentity);
  if (!ci || typeof policyVersion !== 'string' || !policyVersion) return null;

  const h = createHash('sha256');
  h.update('00system-lab-receipt\0v1\0');
  h.update(`policy\0${policyVersion}\0`);
  h.update(`source_type\0${ci.source_type}\0`);
  h.update(`tree_version\0${ci.tree_version}\0`);
  h.update(`tree_sha256\0${ci.tree_sha256}\0`);

  if (ci.source_type === 'archive') {
    h.update(`archive_format\0${ci.archive_format}\0`);
    h.update(`archive_sha256\0${ci.archive_sha256}\0`);
    h.update(`archive_bytes\0${ci.archive_bytes}\0`);
  } else if (ci.source_type === 'git_url') {
    h.update(`git_commit\0${ci.git_commit}\0`);
    h.update(`git_tree\0${ci.git_tree}\0`);
  }

  return `${RECEIPT_VERSION}:sha256:${h.digest('hex')}`;
}

module.exports = {
  REPORT_SCHEMA_VERSION,
  POLICY_VERSION,
  TREE_HASH_VERSION,
  RECEIPT_VERSION,
  DEFAULT_MAX_ENTRIES,
  DEFAULT_MAX_DIRS,
  DEFAULT_MAX_DEPTH,
  DEFAULT_MAX_BYTES,
  TREE_ERROR_DIAGNOSTICS,
  TREE_LIMIT_ERROR_CODES,
  TREE_LIMIT_GAP_REASONS,
  isTreeLimitErrorCode,
  IdentityError,
  isValidSha256Hex,
  isValidGitOid,
  isValidReceipt,
  receiptsEqual,
  validateComponentName,
  validateSourceMeta,
  hashCanonicalTree,
  buildContentIdentity,
  sanitizeContentIdentity,
  computeReceipt,
};
