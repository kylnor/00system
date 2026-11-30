'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { randomUUID } = require('node:crypto');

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

// 0.1.0 placed a bare `init` vault here. Kept so existing users are never orphaned.
function legacyVaultRoot(homeDir = os.homedir()) {
  return path.join(homeDir, '.00system', 'memory');
}

// True when the 0.1.0 vault path exists in any form: a populated, empty or unreadable directory,
// a file, or a symlink (even a dangling one). lstat never follows the link. Any error other than
// "not there" counts as present, so an unreadable parent never reads as a fresh install.
function legacyVaultPresent(homeDir = os.homedir()) {
  try {
    fs.lstatSync(legacyVaultRoot(homeDir));
    return true;
  } catch (error) {
    return !(error && (error.code === 'ENOENT' || error.code === 'ENOTDIR'));
  }
}

// The one default vault location, shared by `00system init` and the setup wizard (including its
// cloud-sync guardrail repoint). Callers decide when to use it; it is always ~/00system-vault.
function defaultVaultRoot(homeDir = os.homedir()) {
  return path.join(homeDir, '00system-vault');
}

function readConfig() {
  const file = configFilePath();
  if (!fs.existsSync(file)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

class ConfigError extends Error {
  constructor(message, file) {
    super(message);
    this.name = 'ConfigError';
    this.code = 'ECONFIG';
    this.path = file;
  }
}

// Strict reader for decisions that would write config. A missing file is {}; a file that exists but
// cannot be read or is not a JSON object throws ConfigError naming the path, and nothing is written.
function readConfigStrict() {
  const file = configFilePath();
  if (!fs.existsSync(file)) return {};
  let parsed;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (error) {
    throw new ConfigError(
      `Config file ${file} is not valid JSON (${error.message}). Fix it, or pass --root <path> to choose the vault explicitly.`,
      file,
    );
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new ConfigError(
      `Config file ${file} must contain a JSON object. Fix it, or pass --root <path> to choose the vault explicitly.`,
      file,
    );
  }
  return parsed;
}

// Where a config write lands. A symlinked config.json is written through to its target, so the
// link survives; a dangling link resolves to the path it names (whose directory must exist).
function configWriteTarget(file) {
  let current = file;
  for (let hops = 0; hops < 40; hops++) {
    let stat;
    try {
      stat = fs.lstatSync(current);
    } catch (error) {
      if (error && error.code === 'ENOENT') return { target: current, linked: current !== file };
      throw error;
    }
    if (!stat.isSymbolicLink()) {
      return { target: current === file ? file : fs.realpathSync(current), linked: current !== file };
    }
    current = path.resolve(path.dirname(current), fs.readlinkSync(current));
  }
  const error = new Error(`Too many symbolic links resolving ${file}.`);
  error.code = 'ELOOP';
  throw error;
}

function saveConfig(patch) {
  const file = configFilePath();
  const { target, linked } = configWriteTarget(file);
  const dir = path.dirname(target);
  if (!linked) fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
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
    fs.renameSync(staged, target);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return { path: file, config: next };
}

function envVaultRoot() {
  const override = process.env.ZEROSYSTEM_VAULT ?? process.env['00SYSTEM_VAULT'];
  return override ? path.resolve(expandHome(override)) : null;
}

function savedVaultRoot(config = readConfig()) {
  const saved = config.vault;
  return typeof saved === 'string' && saved.trim() ? path.resolve(expandHome(saved)) : null;
}

// Precedence: --root > ZEROSYSTEM_VAULT / 00SYSTEM_VAULT > saved `vault` in config.json > null.
function resolveVaultRoot(explicitRoot) {
  if (explicitRoot) return path.resolve(expandHome(explicitRoot));
  return envVaultRoot() || savedVaultRoot();
}

module.exports = {
  expandHome,
  configFilePath,
  defaultVaultRoot,
  // Kept for callers of the 0.1.0 name.
  defaultInitRoot: defaultVaultRoot,
  legacyVaultRoot,
  legacyVaultPresent,
  readConfig,
  readConfigStrict,
  ConfigError,
  saveConfig,
  envVaultRoot,
  savedVaultRoot,
  resolveVaultRoot,
};
