'use strict';

// Turning coding guardrails on and off for one vault. Everything is planned and
// validated before the first write.

const os = require('node:os');
const { VaultError } = require('../vault/schema');
const { openRoot } = require('../vault/files');
const { guardHookReport, planGuardHook, planGuardRemoval, writeGuardPlan } = require('../vault/connect');
const { detectConnectedHarnesses } = require('../zero/rounds');
const {
  DEFAULT_MAX_ROUNDS,
  parseMaxRounds,
  codingSettings,
  assertConfigWritable,
  saveCodingSettings,
} = require('./settings');
const { planRules, applyRules } = require('./rules');

function connectedTo(root, homeDir) {
  return detectConnectedHarnesses(homeDir, root)
    .filter(entry => entry.connected && entry.vault_match)
    .map(entry => entry.harness);
}

function enableCoding(rootInput, { maxReviewRounds, homeDir = os.homedir() } = {}) {
  const { root, meta, strictPerms } = openRoot(rootInput, true);
  assertConfigWritable();
  const cap = maxReviewRounds === undefined || maxReviewRounds === null
    ? (codingSettings(root)?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS)
    : parseMaxRounds(maxReviewRounds);

  const rules = planRules(root, strictPerms, { enabled: true, cap });
  const hooks = connectedTo(root, homeDir).map(harness => planGuardHook(harness, root, { homeDir }));

  const rulesResult = applyRules(root, strictPerms, meta.mode, rules);
  saveCodingSettings(root, { enabled: true, maxReviewRounds: cap });

  const harnesses = [];
  const backups = [];
  for (const plan of hooks) {
    if (plan.content !== null) {
      const backup = writeGuardPlan(plan);
      if (backup) backups.push(backup);
    }
    harnesses.push({ harness: plan.harness, ...guardHookReport(plan.harness, true) });
  }

  return {
    state: 'enabled',
    root,
    max_review_rounds: cap,
    rules: { guide: rulesResult.guide, shared: rulesResult.shared },
    harnesses,
    backups,
    pin_required: rulesResult.pin_required,
    next_steps: rulesResult.next_steps,
  };
}

function disableCoding(rootInput, { homeDir = os.homedir() } = {}) {
  const { root, meta, strictPerms } = openRoot(rootInput, true);
  assertConfigWritable();
  const cap = codingSettings(root)?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS;

  const rules = planRules(root, strictPerms, { enabled: false, cap });
  const removals = ['codex', 'claude']
    .map(harness => planGuardRemoval(harness, root, { homeDir }))
    .filter(Boolean);

  const rulesResult = applyRules(root, strictPerms, meta.mode, rules);
  saveCodingSettings(root, { enabled: false, maxReviewRounds: cap });

  const backups = [];
  for (const plan of removals) {
    const backup = writeGuardPlan(plan);
    if (backup) backups.push(backup);
  }

  return {
    state: 'disabled',
    root,
    max_review_rounds: cap,
    rules: { guide: rulesResult.guide, shared: rulesResult.shared },
    hooks_removed: removals.map(plan => plan.harness),
    backups,
    pin_required: rulesResult.pin_required,
    next_steps: rulesResult.next_steps,
  };
}

function codingStatus(rootInput, { homeDir = os.homedir() } = {}) {
  const { root } = openRoot(rootInput, true);
  const settings = codingSettings(root);
  return {
    state: settings?.enabled ? 'enabled' : 'disabled',
    root,
    configured: Boolean(settings),
    max_review_rounds: settings?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS,
    harnesses: connectedTo(root, homeDir).map(harness => {
      if (!settings?.enabled) return { harness, guard_hook: 'off' };
      let pending = null;
      try {
        pending = planGuardHook(harness, root, { homeDir });
      } catch (error) {
        if (!(error instanceof VaultError)) throw error;
        return { harness, guard_hook: 'blocked', guard_note: error.message };
      }
      if (!pending.path) return { harness, ...guardHookReport(harness, true) };
      // `content` non-null means the hooks file does not yet hold our entry.
      if (pending.content !== null) {
        return { harness, guard_hook: 'missing', guard_note: 'The guard hook is not installed. Run `00system coding enable` to add it.' };
      }
      // Codex trust state is not readable from here, so say what it still needs.
      return { harness, ...guardHookReport(harness, true) };
    }),
  };
}

module.exports = { enableCoding, disableCoding, codingStatus };
