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

function isPopulatedDir(dir) {
  try {
    return fs.statSync(dir).isDirectory() && fs.readdirSync(dir).some(name => name !== '.DS_Store');
  } catch {
    return false;
  }
}

// The one default vault location, shared by `00system init` and the setup wizard (including its
// cloud-sync guardrail repoint). Callers use it only when no root came from --root,
// ZEROSYSTEM_VAULT / 00SYSTEM_VAULT, or a valid saved `vault` in config.json. It returns:
//   1. ~/.00system/memory (the 0.1.0 location) when that directory exists and is non-empty
//      and ~/00system-vault does not exist, so a 0.1.0 vault is never orphaned;
//   2. otherwise ~/00system-vault.
function defaultVaultRoot(homeDir = os.homedir()) {
  const current = path.join(homeDir, '00system-vault');
  const legacy = legacyVaultRoot(homeDir);
  if (!fs.existsSync(current) && isPopulatedDir(legacy)) return legacy;
  return current;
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
    fs.renameSync(staged, file);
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
  readConfig,
  readConfigStrict,
  ConfigError,
  saveConfig,
  envVaultRoot,
  savedVaultRoot,
  resolveVaultRoot,
};
