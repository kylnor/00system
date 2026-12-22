'use strict';

const fs = require('node:fs');
const path = require('node:path');

const IS_WINDOWS = process.platform === 'win32';

// path.relative ignores case on Windows and returns an absolute path across drives.
function isWithin(parent, child, pathApi = path) {
  const relative = pathApi.relative(parent, child);
  return relative === '' ||
    (relative !== '..' && !relative.startsWith('..' + pathApi.sep) && !pathApi.isAbsolute(relative));
}

function pathsOverlap(left, right, pathApi = path) {
  return isWithin(left, right, pathApi) || isWithin(right, left, pathApi);
}

function samePath(left, right, pathApi = path) {
  return pathApi.relative(left, right) === '';
}

// Identity of a file, from an open descriptor or a path. BigInt keeps the full 64-bit NTFS file ID.
// Node 22 on Windows reports a different device number by path than by descriptor, so only the
// file ID is comparable there.
function fileIdentity(target) {
  const stat = typeof target === 'number'
    ? fs.fstatSync(target, { bigint: true })
    : fs.lstatSync(target, { bigint: true, throwIfNoEntry: false });
  if (!stat) return null;
  return IS_WINDOWS ? `${stat.ino}` : `${stat.dev}:${stat.ino}`;
}

// Virus scanners and search indexers briefly hold new files open on Windows, which fails a rename.
function renameWithRetry(from, to, { windows = IS_WINDOWS, attempts = 10 } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      fs.renameSync(from, to);
      return;
    } catch (error) {
      if (!windows || attempt >= attempts || !['EPERM', 'EACCES', 'EBUSY'].includes(error?.code)) throw error;
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(200, 10 * attempt));
    }
  }
}

// System tools are started by full path: a bare name would search the current directory first.
function windowsSystemTool(...segments) {
  return path.win32.join(process.env.SystemRoot || 'C:\\Windows', 'System32', ...segments);
}

// A word that needs no quotes in PowerShell or cmd.exe.
function isPlainWindowsWord(value) {
  return /^[\p{L}\p{N}_.:\\/=+-]+$/u.test(value);
}

// Characters that PowerShell or cmd.exe still interpret inside double quotes, including the
// typographic quotes that PowerShell treats as a closing double quote.
function hasUnsafeWindowsQuoting(value) {
  return /["%$`\u201c\u201d\u201e\u0000-\u001f\u007f]/.test(value);
}

// One argument, quoted for PowerShell. Double quotes also work in cmd.exe, so they are preferred.
function windowsShellArg(value) {
  const text = String(value);
  if (isPlainWindowsWord(text)) return text;
  if (!hasUnsafeWindowsQuoting(text)) return `"${text}"`;
  return `'${text.replace(/['\u2018\u2019\u201a\u201b]/g, '$&$&')}'`;
}

// One argument for a program started without a shell (CommandLineToArgvW rules).
function windowsProcessArg(value) {
  const text = String(value);
  if (text && !/[\s"]/.test(text)) return text;
  return `"${text.replace(/(\\*)"/g, '$1$1\\"').replace(/(\\+)$/, '$1$1')}"`;
}

function assertNotNativeWindows(feature, platform = process.platform) {
  if (platform !== 'win32') return;
  throw new Error(`${feature} does not run on native Windows yet. Use it inside WSL 2, or on Linux or macOS.`);
}

module.exports = {
  IS_WINDOWS,
  isWithin,
  pathsOverlap,
  samePath,
  fileIdentity,
  renameWithRetry,
  windowsSystemTool,
  isPlainWindowsWord,
  hasUnsafeWindowsQuoting,
  windowsShellArg,
  windowsProcessArg,
  assertNotNativeWindows,
};
