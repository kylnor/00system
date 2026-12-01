'use strict';

// Turning coding guardrails on and off for one vault. Everything is planned and
// validated before the first write.

const { openRoot } = require('../vault/files');
const { effectiveCap, storeCap } = require('./guard');
const {
  DEFAULT_MAX_ROUNDS,
  parseMaxRounds,
  codingSettings,
  assertConfigWritable,
  saveCodingSettings,
} = require('./settings');
const { planRules, applyRules } = require('./rules');

// Said wherever the state is reported, so nobody assumes something is watching.
const RULES_ONLY = 'Coding guardrails are rules-only (prompt-governed) on every tool, including Claude Code, Codex, and Antigravity: nothing intercepts a push or a review. Rounds are counted only when `00system guard record` runs.';

const enforcement = { enforcement: 'rules-only', note: RULES_ONLY };

function enableCoding(rootInput, { maxReviewRounds } = {}) {
  const { root, meta, strictPerms } = openRoot(rootInput, true);
  assertConfigWritable();
  // Reading the current cap also refuses a damaged counter file before the first write.
  const current = effectiveCap(root);
  const cap = maxReviewRounds === undefined || maxReviewRounds === null
    ? current
    : parseMaxRounds(maxReviewRounds);

  const rules = planRules(root, strictPerms, { enabled: true, cap });
  const rulesResult = applyRules(root, strictPerms, meta.mode, rules);
  saveCodingSettings(root, { enabled: true, maxReviewRounds: cap });
  storeCap(root, cap);

  return {
    state: 'enabled',
    root,
    max_review_rounds: cap,
    rules: { guide: rulesResult.guide, shared: rulesResult.shared },
    ...enforcement,
    pin_required: rulesResult.pin_required,
    next_steps: rulesResult.next_steps,
  };
}

function disableCoding(rootInput) {
  const { root, meta, strictPerms } = openRoot(rootInput, true);
  assertConfigWritable();
  const cap = codingSettings(root)?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS;

  const rules = planRules(root, strictPerms, { enabled: false, cap });
  const rulesResult = applyRules(root, strictPerms, meta.mode, rules);
  saveCodingSettings(root, { enabled: false, maxReviewRounds: cap });

  return {
    state: 'disabled',
    root,
    max_review_rounds: cap,
    rules: { guide: rulesResult.guide, shared: rulesResult.shared },
    pin_required: rulesResult.pin_required,
    next_steps: rulesResult.next_steps,
  };
}

function codingStatus(rootInput) {
  const { root } = openRoot(rootInput, true);
  const settings = codingSettings(root);
  return {
    state: settings?.enabled ? 'enabled' : 'disabled',
    root,
    configured: Boolean(settings),
    max_review_rounds: effectiveCap(root),
    ...(settings?.enabled ? enforcement : {}),
  };
}

module.exports = { RULES_ONLY, enableCoding, disableCoding, codingStatus };
