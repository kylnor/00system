'use strict';

// Is a script path this package's CLI entry point? An unrelated `index.js` must
// never be mistaken for ours, least of all by code that removes hook entries.

const fs = require('node:fs');
const path = require('node:path');

const INDEX_JS = path.resolve(__dirname, '..', '..', 'index.js');

function realPath(file) {
  try {
    return fs.realpathSync(file);
  } catch {
    return file;
  }
}

function packageName(dir) {
  const file = path.join(dir, 'package.json');
  try {
    // Checked before reading: a pipe at this name would never return.
    return fs.statSync(file).isFile() ? JSON.parse(fs.readFileSync(file, 'utf8')).name : null;
  } catch {
    return null;
  }
}

function isOwnEntry(script) {
  if (path.basename(script) !== 'index.js') return false;
  const resolved = path.resolve(script);
  if (realPath(resolved) === realPath(INDEX_JS)) return true;
  const dir = path.dirname(resolved);
  return path.basename(dir) === '00system' || packageName(dir) === '00system';
}

module.exports = { isOwnEntry };
