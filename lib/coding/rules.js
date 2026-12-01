'use strict';

// The two vault files coding guardrails own: crew/coding.md (whole file, until a
// human edits it) and one marked block inside crew/shared.md.

const fs = require('node:fs');
const path = require('node:path');
const { VaultError, hash } = require('../vault/schema');
const { confinedPath, owned, ownedRuntimeFile, readFile, publish, MAX_FILE } = require('../vault/files');
const { policyAt } = require('../vault/review');
const { ROUNDS_BASELINE } = require('../zero/notice');

const TEMPLATE = path.resolve(__dirname, '..', '..', 'templates', 'coding.md');
const SHARED = 'crew/shared.md';
const GUIDE = 'crew/coding.md';
const MAX_SHARED = 16_384;
const BEGIN = '<!-- 00system:coding:begin -->';
const END = '<!-- 00system:coding:end -->';
const STAMP_RE = /<!-- 00system-coding sha256:([0-9a-f]{64}) -->\n$/;

// A short cap drops the checkpoints it could never reach.
function dropUnreachable(lines, cap) {
  return lines.filter(line => !(
    (cap <= 3 && line.includes('**Round 3:**')) || (cap <= 4 && line.includes('**Round 4:**'))
  ));
}

function renderGuide(cap) {
  const template = fs.readFileSync(TEMPLATE, 'utf8').replace(/\r\n/g, '\n');
  const body = dropUnreachable(template.split('\n'), cap)
    .join('\n')
    .replaceAll('{{MAX_ROUNDS}}', String(cap))
    .replace(/\n*$/, '\n');
  return `${body}<!-- 00system-coding sha256:${hash(body)} -->\n`;
}

// True only when the file is exactly what some run of 00system wrote.
function isUnmodifiedGuide(text) {
  const match = STAMP_RE.exec(text);
  return Boolean(match) && hash(text.slice(0, match.index)) === match[1];
}

function renderBlock(cap) {
  const checkpoints = [
    cap > 3 ? 'At round 3, check the approach: if blockers are not falling, redesign or cut scope.' : '',
    cap > 4 ? 'At round 4, freeze the spec: out-of-scope findings become follow-up tickets.' : '',
  ].filter(Boolean).join(' ');
  return [
    BEGIN,
    '## Coding Guardrails',
    '(Managed by `00system coding`. Edits inside this block are replaced, so write your own rules outside it.)',
    '- Work on an isolated branch or worktree, never on the default branch. Get an independent cold review before merge.',
    `- Review loops stop at ${cap} rounds per pull request or branch. ${checkpoints}${checkpoints ? ' ' : ''}Three new finding classes in a row means the approach is wrong: redesign or cut.`,
    `- At round ${cap}, or when \`00system guard\` says stop: stop watching, cancel pending reviews, never promise another round, and report what is open with the options (ship, cut scope, shelve). Only a human resets the counter.`,
    '- Record any review the hook cannot see with `00system guard record owner/repo@branch --kind review` (on tools without hooks, pushes too, with `--kind push`). Full rules: `crew/coding.md` in this vault.',
    END,
  ].join('\n');
}

function findBlock(text) {
  const marks = marker => [...text.matchAll(new RegExp(`^${marker}(?=\\r?$)`, 'gm'))].map(m => m.index);
  const begins = marks(BEGIN);
  const ends = marks(END);
  if (!begins.length && !ends.length) return null;
  if (begins.length !== 1 || ends.length !== 1 || ends[0] < begins[0]) {
    throw new VaultError(`${SHARED} has damaged 00system coding markers. Fix or delete those marker lines, then retry.`);
  }
  return { start: begins[0], end: ends[0] + END.length };
}

function withBlock(text, block) {
  const found = findBlock(text);
  if (found) return text.slice(0, found.start) + block + text.slice(found.end);
  const head = text.replace(/\n*$/, '');
  return head ? `${head}\n\n${block}\n` : `${block}\n`;
}

function withoutBlock(text) {
  const found = findBlock(text);
  if (!found) return text;
  const before = text.slice(0, found.start).replace(/(\r?\n)*$/, '');
  const after = text.slice(found.end).replace(/^(\r?\n)*/, '');
  if (!before) return after;
  return after ? `${before}\n\n${after}` : `${before}\n`;
}

function readVaultText(root, relative, max, strictPerms) {
  if (!owned(path.join(root, 'crew'), 'dir', strictPerms)) return null;
  const target = confinedPath(root, relative, strictPerms);
  return owned(target, 'file', strictPerms) ? readFile(target, max, strictPerms) : null;
}

// Everything is read and validated here; applyRules() only writes.
function planRules(root, strictPerms, { enabled, cap }) {
  const shared = readVaultText(root, SHARED, MAX_SHARED, strictPerms);
  const guide = readVaultText(root, GUIDE, MAX_FILE, strictPerms);
  const writes = [];
  const result = { guide: 'unchanged', shared: 'unchanged' };

  if (enabled) {
    if (shared === null) {
      throw new VaultError(`${SHARED} is missing. Restore it (or run \`00system init\` on a fresh vault), then retry.`);
    }
    const nextShared = withBlock(shared, renderBlock(cap));
    if (Buffer.byteLength(nextShared) > MAX_SHARED) {
      throw new VaultError(`${SHARED} would exceed its 16 KB limit with the coding block. Trim it, then retry.`);
    }
    if (nextShared !== shared) {
      result.shared = findBlock(shared) ? 'updated' : 'added';
      writes.push({ relative: SHARED, content: nextShared });
    }
    const nextGuide = renderGuide(cap);
    if (guide === null) {
      result.guide = 'written';
      writes.push({ relative: GUIDE, content: nextGuide });
    } else if (guide !== nextGuide) {
      if (isUnmodifiedGuide(guide)) {
        result.guide = 'updated';
        writes.push({ relative: GUIDE, content: nextGuide });
      } else {
        result.guide = 'kept_custom';
      }
    }
  } else {
    if (shared !== null) {
      const nextShared = withoutBlock(shared);
      if (nextShared !== shared) {
        result.shared = 'removed';
        writes.push({ relative: SHARED, content: nextShared });
      }
    }
    if (guide === null) {
      result.guide = 'absent';
    } else if (isUnmodifiedGuide(guide)) {
      result.guide = 'removed';
      writes.push({ relative: GUIDE, content: null });
    } else {
      result.guide = 'kept_custom';
    }
  }
  return { writes, result };
}

function applyRules(root, strictPerms, vaultMode, plan) {
  const runtime = path.join(root, '.00system');
  for (const { relative, content } of plan.writes) {
    const target = confinedPath(root, relative, strictPerms);
    if (content === null) fs.rmSync(target, { force: true });
    else publish(runtime, target, content, true);
  }

  // Report stale pins and baselines. Never re-pin or accept on the owner's behalf.
  const nextSteps = [];
  const sharedWrite = plan.writes.find(w => w.relative === SHARED);
  const policy = policyAt(root, strictPerms);
  const hasPins = Boolean(policy.shared) || policy.callers.some(c => Boolean(c.soul || c.voice));
  const pinRequired = Boolean(sharedWrite && (hasPins || vaultMode === 'strict') && policy.shared !== hash(sharedWrite.content));
  if (pinRequired) nextSteps.push('00system memory pin');
  if (plan.writes.length && ownedRuntimeFile(root, ROUNDS_BASELINE, strictPerms)) {
    nextSteps.push('00system zero rounds --accept-baseline');
  }
  return { ...plan.result, pin_required: pinRequired, next_steps: nextSteps };
}

module.exports = { SHARED, GUIDE, planRules, applyRules };
