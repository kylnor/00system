'use strict';

const path = require('node:path');
const { VaultError } = require('../vault/schema');
const { UnsafePathError, openRoot, ownedRuntimeFile, readFile, publish, MAX_FILE } = require('../vault/files');
const { withFileLock } = require('../vault/capture');
const { resolveVaultRoot } = require('../config');
const { DEFAULT_MAX_ROUNDS, codingSettings } = require('./settings');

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

function capFor(root) {
  return codingSettings(root)?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS;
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
  for (const [ref, entry] of Object.entries(parsed.refs)) {
    const review = count(entry?.review);
    const push = count(entry?.push);
    const refused = count(entry?.refused);
    if (review === null || push === null || refused === null) throw damaged();
    state.refs[ref] = { review, push, refused, updated_at: String(entry.updated_at || '') };
  }
  return state;
}

const serialize = state => JSON.stringify(state, null, 2) + '\n';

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

// All or nothing: if any action is over the cap, the others are not counted, because
// the caller is about to refuse the whole command.
function recordRounds(rootInput, actions) {
  // One command is one attempt per ref and kind, however many ways it spells it
  // (for example `git push || git push --set-upstream origin HEAD`).
  const unique = new Map();
  for (const action of actions) {
    const entry = { ref: checkRef(action.ref), kind: checkKind(action.kind) };
    unique.set(`${entry.kind} ${entry.ref}`, entry);
  }
  const wanted = [...unique.values()];
  return withState(rootInput, (root, state) => {
    const cap = capFor(root);
    const now = new Date().toISOString();
    const next = Object.create(null);
    const blocked = new Set();
    for (const { ref, kind } of wanted) {
      next[ref] ??= { review: 0, push: 0, refused: 0, ...state.refs[ref] };
      // Once refused, a ref stays stopped for every kind until a human resets it.
      if (next[ref].refused > 0 || next[ref][kind] >= cap) blocked.add(ref);
      else next[ref][kind] += 1;
    }
    for (const ref of Object.keys(next)) {
      if (blocked.size && !blocked.has(ref)) continue;
      const entry = blocked.has(ref)
        ? { review: 0, push: 0, refused: 0, ...state.refs[ref] }
        : next[ref];
      if (blocked.has(ref)) entry.refused += 1;
      entry.updated_at = now;
      state.refs[ref] = entry;
    }
    pruneState(state, cap);
    writeState(root, state);
    const results = Object.keys(next).map(ref => describeRef(ref, state.refs[ref], cap));
    const stopped = results.filter(info => blocked.has(info.ref));
    return {
      allowed: stopped.length === 0,
      results,
      message: stopped.map(info => stopMessage(root, info)).join('\n'),
    };
  });
}

function recordRound(rootInput, ref, kind = 'review') {
  const outcome = recordRounds(rootInput, [{ ref, kind }]);
  const [info] = outcome.results;
  return {
    ...info,
    state: outcome.allowed ? info.state : 'tripped',
    allowed: outcome.allowed,
    kind,
    ...(outcome.allowed && kind === 'review' ? { guidance: roundGuidance(info.review, info.max_review_rounds) } : {}),
    ...(outcome.allowed ? {} : { message: outcome.message }),
  };
}

// Read-only. With a kind, only that counter is compared against the cap.
function checkRound(rootInput, ref, kind = null) {
  checkRef(ref);
  if (kind !== null) checkKind(kind);
  const { root, strictPerms } = openRoot(rootInput, true);
  const cap = capFor(root);
  const entry = readState(root, strictPerms).refs[ref];
  const info = describeRef(ref, entry, cap);
  const over = kind === null
    ? info.state === 'tripped'
    : (entry?.[kind] ?? 0) > cap || (entry?.refused ?? 0) > 0;
  return {
    ...info,
    state: over ? 'tripped' : (info.state === 'tripped' ? 'at_cap' : info.state),
    allowed: !over,
    ...(over ? { message: stopMessage(root, info) } : {}),
  };
}

function guardStatus(rootInput) {
  const { root, strictPerms } = openRoot(rootInput, true);
  const settings = codingSettings(root);
  const cap = capFor(root);
  const state = readState(root, strictPerms);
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
    const previous = describeRef(ref, state.refs[ref], capFor(root));
    delete state.refs[ref];
    writeState(root, state);
    return { state: 'reset', ref, previous_rounds: previous.rounds };
  });
}

// Zero-token input for morning rounds: every ref at or past the cap.
function guardFindings(root, strictPerms) {
  const settings = codingSettings(root);
  if (settings && !settings.enabled) return [];
  const cap = settings?.maxReviewRounds ?? DEFAULT_MAX_ROUNDS;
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
  recordRounds,
  checkRound,
  guardStatus,
  resetRef,
  guardFindings,
};
