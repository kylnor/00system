'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');
const { renameWithRetry } = require('./platform');

function expandHome(value) {
  if (typeof value !== 'string') return value;
  if (value === '~') return os.homedir();
  if (value.startsWith('~/') || value.startsWith('~\\')) {
    return path.join(os.homedir(), value.slice(2));
  }
  return value;
}

function configFilePath() {
  const override = process.env.ZEROSYSTEM_CONFIG ?? process.env['00SYSTEM_CONFIG'];
  if (override) return path.resolve(expandHome(override));
  const base = process.env.XDG_CONFIG_HOME
    ? path.resolve(expandHome(process.env.XDG_CONFIG_HOME))
    : path.join(os.homedir(), '.config');
  return path.join(base, '00system', 'config.json');
}

function defaultInitRoot() {
  return path.join(os.homedir(), '.00system', 'memory');
}

function assertRegularConfigFile(file) {
  let lstat;
  try {
    lstat = fs.lstatSync(file);
  } catch (err) {
    if (err && err.code === 'ENOENT') return false;
    throw err;
  }
  if (lstat.isSymbolicLink()) {
    let stat;
    try {
      stat = fs.statSync(file);
    } catch {
      throw new Error(`Config path is not a regular file: ${file}`);
    }
    if (!stat.isFile()) {
      throw new Error(`Config path is not a regular file: ${file}`);
    }
    return true;
  }
  if (!lstat.isFile()) {
    throw new Error(`Config path is not a regular file: ${file}`);
  }
  return true;
}

function readConfig() {
  const file = configFilePath();
  if (!assertRegularConfigFile(file)) return {};
  const flags = fs.constants.O_RDONLY | (fs.constants.O_NONBLOCK || 0);
  let fd;
  try {
    fd = fs.openSync(file, flags);
  } catch (err) {
    if (err && err.code === 'ENOENT') return {};
    throw err;
  }
  try {
    if (!fs.fstatSync(fd).isFile()) {
      throw new Error(`Config path is not a regular file: ${file}`);
    }
    const parsed = JSON.parse(fs.readFileSync(fd, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch (err) {
    if (err && typeof err.message === 'string' && err.message.startsWith('Config path is not a regular file:')) {
      throw err;
    }
    return {};
  } finally {
    fs.closeSync(fd);
  }
}

function saveConfig(patch) {
  const file = configFilePath();
  const dir = path.dirname(file);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const next = { ...readConfig(), ...patch };
  const staged = path.join(dir, `.config-${randomUUID()}.tmp`);
  try {
    const fd = fs.openSync(staged, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, 0o600);
    try {
      fs.writeFileSync(fd, JSON.stringify(next, null, 2) + '\n', 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    renameWithRetry(staged, file);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return { path: file, config: next };
}

function resolveVaultRoot(explicitRoot) {
  if (explicitRoot) return path.resolve(expandHome(explicitRoot));
  const override = process.env.ZEROSYSTEM_VAULT ?? process.env['00SYSTEM_VAULT'];
  if (override) return path.resolve(expandHome(override));
  const saved = readConfig().vault;
  if (typeof saved === 'string' && saved.trim()) return path.resolve(expandHome(saved));
  return null;
}

module.exports = { expandHome, configFilePath, defaultInitRoot, readConfig, saveConfig, resolveVaultRoot };
