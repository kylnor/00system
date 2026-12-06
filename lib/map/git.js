'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.vercel',
  '.turbo',
  '.cache',
  '.00system',
  'dist',
  'build',
  'out',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'vendor',
  '.pytest_cache',
  '.mypy_cache',
]);

const SCANNABLE_EXTS = new Set([
  '.ts',
  '.tsx',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.mts',
  '.cts',
  '.py',
  '.sql',
]);

const SCANNABLE_BASENAMES = new Set([
  'wrangler.toml',
  'wrangler.json',
  'wrangler.jsonc',
  'tsconfig.json',
  'jsconfig.json',
]);

const MAX_FILE_BYTES = 2 * 1024 * 1024;

function toPosix(relPath) {
  return relPath.split(path.sep).join('/');
}

function isEnvFile(relPath) {
  const base = path.basename(relPath).toLowerCase();
  return base === '.env' || base.startsWith('.env.');
}

function hasIgnoredSegment(posixPath) {
  const parts = posixPath.split('/');
  for (let i = 0; i < parts.length - 1; i++) {
    if (IGNORED_DIRS.has(parts[i])) return true;
  }
  return false;
}

function isScannableFile(posixPath) {
  if (isEnvFile(posixPath)) return false;
  if (hasIgnoredSegment(posixPath)) return false;
  const base = path.posix.basename(posixPath);
  if (SCANNABLE_BASENAMES.has(base)) return true;
  const ext = path.posix.extname(base).toLowerCase();
  return SCANNABLE_EXTS.has(ext);
}

function runGit(repoPath, args) {
  try {
    return execFileSync('git', ['-C', repoPath, ...args], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 32 * 1024 * 1024,
    });
  } catch {
    return null;
  }
}

function getGitMetadata(repoPath) {
  const resolved = path.resolve(repoPath);
  let stat;
  try {
    stat = fs.statSync(resolved);
  } catch {
    throw new Error(`Repository path does not exist: ${resolved}`);
  }
  if (!stat.isDirectory()) {
    throw new Error(`Repository path is not a directory: ${resolved}`);
  }
  const top = runGit(resolved, ['rev-parse', '--show-toplevel']);
  if (!top) {
    return {
      isGit: false,
      repoRoot: resolved,
      headSha: null,
      branch: null,
    };
  }
  const repoRoot = path.resolve(top.trim());
  const headRaw = runGit(repoRoot, ['rev-parse', 'HEAD']);
  const branchRaw = runGit(repoRoot, ['rev-parse', '--abbrev-ref', 'HEAD']);
  return {
    isGit: true,
    repoRoot,
    headSha: headRaw ? headRaw.trim() : null,
    branch: branchRaw ? branchRaw.trim() : null,
  };
}

function walkDir(root, relDir, out) {
  const absDir = relDir ? path.join(root, relDir) : root;
  let entries;
  try {
    entries = fs.readdirSync(absDir, { withFileTypes: true });
  } catch {
    return;
  }
  for (const entry of entries) {
    if (entry.isSymbolicLink()) continue;
    const rel = relDir ? `${relDir}/${entry.name}` : entry.name;
    if (entry.isDirectory()) {
      if (IGNORED_DIRS.has(entry.name)) continue;
      walkDir(root, rel, out);
    } else if (entry.isFile()) {
      if (isScannableFile(rel)) out.push(rel);
    }
  }
}

function isConfinedFile(realRoot, absPath) {
  let lstat;
  try {
    lstat = fs.lstatSync(absPath);
  } catch {
    return null;
  }
  if (!lstat.isFile() || lstat.isSymbolicLink()) return null;
  let realTarget;
  try {
    realTarget = fs.realpathSync(absPath);
  } catch {
    return null;
  }
  if (realTarget !== realRoot && !realTarget.startsWith(realRoot + path.sep)) {
    return null;
  }
  return lstat;
}

function readConfinedFile(repoRoot, relPath) {
  if (isEnvFile(relPath)) return '';
  const realRoot = fs.realpathSync(repoRoot);
  const abs = path.join(repoRoot, relPath);
  const stat = isConfinedFile(realRoot, abs);
  if (!stat || stat.size > MAX_FILE_BYTES) {
    throw new Error(`Refused to read unconfined or oversized file: ${relPath}`);
  }
  const noFollow = process.platform !== 'win32' && typeof fs.constants.O_NOFOLLOW === 'number'
    ? fs.constants.O_NOFOLLOW
    : 0;
  const fd = fs.openSync(abs, fs.constants.O_RDONLY | noFollow);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile() || fstat.size > MAX_FILE_BYTES) {
      throw new Error(`Refused to read non-regular or oversized file: ${relPath}`);
    }
    return fs.readFileSync(fd, 'utf8');
  } finally {
    fs.closeSync(fd);
  }
}

function listRepoFiles(repoRoot, isGit) {
  const realRoot = fs.realpathSync(repoRoot);
  const candidates = [];
  if (isGit) {
    const raw = runGit(repoRoot, ['ls-files', '-z', '--cached', '--others', '--exclude-standard']);
    if (raw !== null) {
      for (const item of raw.split('\0')) {
        if (!item) continue;
        const posix = toPosix(item);
        if (isScannableFile(posix)) candidates.push(posix);
      }
    } else {
      walkDir(repoRoot, '', candidates);
    }
  } else {
    walkDir(repoRoot, '', candidates);
  }

  const unique = Array.from(new Set(candidates)).sort();
  const valid = [];
  for (const posix of unique) {
    if (isEnvFile(posix)) continue;
    const abs = path.join(repoRoot, posix);
    const stat = isConfinedFile(realRoot, abs);
    if (!stat || stat.size > MAX_FILE_BYTES) continue;
    valid.push(posix);
  }
  return valid;
}

module.exports = {
  IGNORED_DIRS,
  MAX_FILE_BYTES,
  isEnvFile,
  isScannableFile,
  isConfinedFile,
  readConfinedFile,
  getGitMetadata,
  listRepoFiles,
};
