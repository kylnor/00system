'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { VaultError } = require('../vault/schema');
const { readConfig, saveConfig, configFilePath } = require('../config');

const DEFAULT_MAX_ROUNDS = 8;
const MIN_ROUNDS = 1;
const MAX_ROUNDS = 20;

function isValidCap(value) {
  return Number.isInteger(value) && value >= MIN_ROUNDS && value <= MAX_ROUNDS;
}

// Strict: plain decimal digits only, so "8.0", "1e1", " 8" and "-1" are all rejected.
function parseMaxRounds(raw) {
  const value = typeof raw === 'string' && /^[0-9]{1,3}$/.test(raw) ? Number(raw) : raw;
  if (!isValidCap(value)) {
    throw new VaultError(`\`--max-review-rounds\` must be a whole number from ${MIN_ROUNDS} to ${MAX_ROUNDS}.`);
  }
  return value;
}

function settingsKey(root) {
  const resolved = path.resolve(root);
  try {
    return fs.realpathSync(resolved);
  } catch {
    return resolved;
  }
}

function codingMap() {
  const map = readConfig().coding;
  return map && typeof map === 'object' && !Array.isArray(map) ? map : {};
}

// Returns null when coding guardrails were never configured for this vault.
function codingSettings(root) {
  const map = codingMap();
  const key = settingsKey(root);
  const entry = Object.hasOwn(map, key) ? map[key] : null;
  if (!entry || typeof entry !== 'object') return null;
  return {
    enabled: entry.enabled === true,
    maxReviewRounds: isValidCap(entry.maxReviewRounds) ? entry.maxReviewRounds : DEFAULT_MAX_ROUNDS,
  };
}

// saveConfig() treats an unreadable config as empty, which would drop the saved vault path.
function assertConfigWritable() {
  const file = configFilePath();
  const stat = fs.lstatSync(file, { throwIfNoEntry: false });
  if (!stat) return;
  if (!stat.isFile()) {
    throw new VaultError(`Config file ${file} is a symbolic link or not a regular file, so it was not changed. Replace it with a regular file, then retry.`);
  }
  let parsed = null;
  try {
    parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch {
    parsed = null;
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    throw new VaultError(`Config file ${file} is not a JSON object. Fix or move it first.`);
  }
}

// Only the `coding` key is patched, so the configured vault and backup paths are never touched.
function saveCodingSettings(root, settings) {
  assertConfigWritable();
  saveConfig({
    coding: {
      ...codingMap(),
      [settingsKey(root)]: {
        enabled: Boolean(settings.enabled),
        maxReviewRounds: settings.maxReviewRounds,
      },
    },
  });
}

module.exports = {
  DEFAULT_MAX_ROUNDS,
  MIN_ROUNDS,
  MAX_ROUNDS,
  isValidCap,
  parseMaxRounds,
  codingSettings,
  assertConfigWritable,
  saveCodingSettings,
};
