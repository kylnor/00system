'use strict';

const path = require('node:path');
const { VaultError } = require('../vault/schema');
const { UnsafePathError, openRoot, ownedRuntimeFile, readFile, publish, MAX_FILE } = require('../vault/files');
const { withFileLock } = require('../vault/capture');
const { resolveVaultRoot } = require('../config');
const { DEFAULT_MAX_ROUNDS, isValidCap, codingSettings } = require('./settings');

const GUARD_STATE = '.00system/coding-guard.json';
const GUARD_LOCK = '.00system/coding-guard.lock';
const KINDS = ['review', 'push'];
const MAX_TRACKED_REFS = 500;
const STALE_AFTER_MS = 30 * 24 * 60 * 60 * 1000;
const REF_RE = /^[^\s\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]{1,200}$/;

function checkRef(ref) {
  if (typeof ref !== 'string' || !REF_RE.test(ref)) {
    throw new VaultError('A ref is one token of up to 200 characters, for example `owner/repo@branch`.');
  }
  return ref;
}

function checkKind(kind) {
  if (!KINDS.includes(kind)) throw new VaultError('`--kind` must be `review` or `push`.');
  return kind;
}

function shellArg(value) {
  return /^[A-Za-z0-9._/@#:+=-]+$/.test(value) ? value : `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function resetCommand(root, ref) {
  let isDefault = false;
  try {
    const configured = resolveVaultRoot();
    isDefault = Boolean(configured) && path.resolve(configured) === path.resolve(root);
  } catch {
    isDefault = false;
  }
  return `00system guard reset ${shellArg(ref)}${isDefault ? '' : ` --root ${shellArg(root)}`}`;
}

// The cap travels with the counters, so a different 00system config pointed at the
// same vault cannot quietly raise it. The config only covers a vault with none stored.
function capFor(root, state) {
  return state.cap ?? codingSettings(root)?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS;
}

function emptyState() {
  return { schema: 1, refs: Object.create(null) };
}

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value : null;
}

// A damaged counter file must never read as "no rounds yet", so it throws instead.
function readState(root, strictPerms) {
  if (!ownedRuntimeFile(root, GUARD_STATE, strictPerms)) return emptyState();
  let parsed = null;
  try {
    parsed = JSON.parse(readFile(path.join(root, GUARD_STATE), MAX_FILE, strictPerms));
  } catch (error) {
    if (!(error instanceof SyntaxError)) throw error;
  }
  const damaged = () => new VaultError(
    `${GUARD_STATE} is damaged. A human should inspect it, then move it aside to start the counters over.`,
  );
  if (parsed?.schema !== 1 || !parsed.refs || typeof parsed.refs !== 'object' || Array.isArray(parsed.refs)) {
    throw damaged();
  }
  const state = emptyState();
  if (parsed.max_review_rounds !== undefined) {
    if (!isValidCap(parsed.max_review_rounds)) throw damaged();
    state.cap = parsed.max_review_rounds;
  }
  for (const [ref, entry] of Object.entries(parsed.refs)) {
    const review = count(entry?.review);
    const push = count(entry?.push);
    const refused = count(entry?.refused);
    if (review === null || push === null || refused === null) throw damaged();
    state.refs[ref] = { review, push, refused, updated_at: String(entry.updated_at || '') };
  }
  return state;
}

const serialize = ({ schema, cap, refs }) => JSON.stringify({ schema, max_review_rounds: cap, refs }, null, 2) + '\n';

// What readState() can read back: both a ref count and a byte limit.
function fits(state) {
  return Object.keys(state.refs).length <= MAX_TRACKED_REFS && Buffer.byteLength(serialize(state)) <= MAX_FILE;
}

// Only a counter below the cap and untouched for 30 days may make room. When none
// can, fail closed: forgetting a live counter would restart a runaway loop.
function pruneState(state, cap) {
  if (fits(state)) return;
  const cutoff = new Date(Date.now() - STALE_AFTER_MS).toISOString();
  const stale = Object.keys(state.refs)
    .filter(name => state.refs[name].updated_at < cutoff && describeRef(name, state.refs[name], cap).state === 'ok')
    .sort((a, b) => state.refs[a].updated_at.localeCompare(state.refs[b].updated_at));
  for (const name of stale) {
    delete state.refs[name];
    if (fits(state)) return;
  }
  throw new VaultError(
    `The coding guard counter file is full (limit ${MAX_TRACKED_REFS} refs or ${MAX_FILE / 1024} KB). A human should clear finished ones with \`00system guard reset <ref>\` (see \`00system guard status\`).`,
  );
}

function writeState(root, state) {
  publish(path.join(root, '.00system'), path.join(root, GUARD_STATE), serialize(state), true);
}

function withState(rootInput, fn) {
  const { root, strictPerms } = openRoot(rootInput, true);
  return withFileLock(
    path.join(root, GUARD_LOCK),
    () => fn(root, readState(root, strictPerms)),
    { label: 'coding guard' },
  );
}

// One round is one review or one push. The two are counted side by side, so a normal
// review-then-fix loop spends one round per lap, not two.
function describeRef(ref, entry, cap) {
  const review = entry?.review ?? 0;
  const push = entry?.push ?? 0;
  const refused = entry?.refused ?? 0;
  const rounds = Math.max(review, push);
  const tripped = refused > 0 || rounds > cap;
  return {
    ref,
    review,
    push,
    refused,
    rounds,
    max_review_rounds: cap,
    state: tripped ? 'tripped' : (rounds >= cap ? 'at_cap' : 'ok'),
  };
}

function stopMessage(root, info) {
  return [
    `00system guard: STOP. ${info.ref} has used its ${info.max_review_rounds} review rounds (reviews ${info.review}, pushes ${info.push}).`,
    'Agent: end the loop now. Stop watching the pull request, cancel pending reviews, do not start or promise another round.',
    'Report to the human: what is still open (named), and a recommendation to ship as is, cut scope, or shelve.',
    `Human only, in your own terminal: ${resetCommand(root, info.ref)}`,
  ].join('\n');
}

function roundGuidance(round, cap) {
  if (round >= cap) return `Round ${round} of ${cap}: hard stop. This is the last round, whatever it finds.`;
  if (round === 3) return `Round 3 of ${cap}: approach check. If blockers are not falling, redesign or cut scope now.`;
  if (round >= 4) return `Round ${round} of ${cap}: spec is frozen. Log new out-of-scope findings as follow-up tickets.`;
  return `Round ${round} of ${cap}.`;
}

function recordRound(rootInput, ref, kind = 'review') {
  checkRef(ref);
  checkKind(kind);
  return withState(rootInput, (root, state) => {
    const cap = capFor(root, state);
    const entry = { review: 0, push: 0, refused: 0, ...state.refs[ref] };
    // A new round of this kind needs room under the cap. A ref already past it (the
    // cap was lowered) or already refused stays stopped for every kind until reset.
    const allowed = entry.refused === 0 && entry[kind] < cap && describeRef(ref, entry, cap).state !== 'tripped';
    if (allowed) entry[kind] += 1;
    else entry.refused += 1;
    entry.updated_at = new Date().toISOString();
    state.refs[ref] = entry;
    pruneState(state, cap);
    writeState(root, state);
    const info = describeRef(ref, entry, cap);
    return {
      ...info,
      state: allowed ? info.state : 'tripped',
      allowed,
      kind,
      ...(allowed && kind === 'review' ? { guidance: roundGuidance(info.review, cap) } : {}),
      ...(allowed ? {} : { message: stopMessage(root, info) }),
    };
  });
}

function effectiveCap(rootInput) {
  const { root, strictPerms } = openRoot(rootInput, true);
  return capFor(root, readState(root, strictPerms));
}

function storeCap(rootInput, cap) {
  withState(rootInput, (root, state) => {
    state.cap = cap;
    pruneState(state, cap);
    writeState(root, state);
  });
}

// Read-only.
function checkRound(rootInput, ref) {
  checkRef(ref);
  const { root, strictPerms } = openRoot(rootInput, true);
  const state = readState(root, strictPerms);
  const info = describeRef(ref, state.refs[ref], capFor(root, state));
  const over = info.state === 'tripped';
  return {
    ...info,
    allowed: !over,
    ...(over ? { message: stopMessage(root, info) } : {}),
  };
}

function guardStatus(rootInput) {
  const { root, strictPerms } = openRoot(rootInput, true);
  const settings = codingSettings(root);
  const state = readState(root, strictPerms);
  const cap = capFor(root, state);
  const refs = Object.keys(state.refs).sort().map(ref => ({
    ...describeRef(ref, state.refs[ref], cap),
    updated_at: state.refs[ref].updated_at,
  }));
  return {
    enabled: Boolean(settings?.enabled),
    max_review_rounds: cap,
    tracked: refs.length,
    tripped: refs.filter(info => info.state !== 'ok').map(info => ({
      ref: info.ref,
      state: info.state,
      reset_command: resetCommand(root, info.ref),
    })),
    refs,
  };
}

function resetRef(rootInput, ref) {
  checkRef(ref);
  return withState(rootInput, (root, state) => {
    if (!Object.hasOwn(state.refs, ref)) {
      throw new VaultError(`No guard counter for '${ref}'. Run \`00system guard status\` to see tracked refs.`);
    }
    const previous = describeRef(ref, state.refs[ref], capFor(root, state));
    delete state.refs[ref];
    writeState(root, state);
    return { state: 'reset', ref, previous_rounds: previous.rounds };
  });
}

// Zero-token input for morning rounds: every ref at or past the cap.
function guardFindings(root, strictPerms) {
  const settings = codingSettings(root);
  if (settings && !settings.enabled) return [];
  let state;
  try {
    state = readState(root, strictPerms);
  } catch (error) {
    if (!(error instanceof VaultError) || error instanceof UnsafePathError) throw error;
    return [{
      kind: 'guard_state_issue',
      path: GUARD_STATE,
      detail: error.message,
      suggested_action: `Inspect ${GUARD_STATE}, then move it aside to start the counters over.`,
    }];
  }
  const cap = capFor(root, state);
  return Object.keys(state.refs).sort()
    .map(ref => describeRef(ref, state.refs[ref], cap))
    .filter(info => info.state !== 'ok')
    .map(info => ({
      kind: 'guard_tripped',
      path: GUARD_STATE,
      detail: `${info.ref} is at ${info.rounds} of ${cap} review rounds (${info.state}).`,
      suggested_action: `Decide to ship, cut scope, or shelve, then run \`${resetCommand(root, info.ref)}\`.`,
    }));
}

module.exports = {
  GUARD_STATE,
  KINDS,
  recordRound,
  effectiveCap,
  storeCap,
  checkRound,
  guardStatus,
  resetRef,
  guardFindings,
};
