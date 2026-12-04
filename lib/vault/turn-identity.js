'use strict';

// Turn identity shared by the two writers of session turns: hook capture and the session sweep.
//
// A turn is the same turn when a record of the same harness carries the same `turn:` hash. Inside
// one session that is enough. Across sessions (a hook that names the session differently from the
// log) the text must also agree, because a short turn id can repeat between sessions.
//
// Finding a record by turn hash must not depend on which month directory it landed in, so every
// turn either writer publishes gets a claim file under `.00system/sweep-state/turns/` that points
// at its record. Claims exist only once a sweep has run in the vault; a hook-only vault has none
// and pays nothing. Both writers check and write claims under one harness-wide lock.

const fs = require('node:fs');
const path = require('node:path');
const { decode } = require('./schema');
const { MAX_FILE, inspect, owned, readFile, publish, confinedPath } = require('./files');

const TURN_CLAIM_DIR = '.00system/sweep-state/turns';
const CLAIM_MAX_BYTES = 4096;
const CLAIM_MAX_PATHS = 16;
const RECORD_PATH = /^sources\/events\/\d{4}\/\d{2}\/[a-z0-9-]+\.md$/;
const TURN_SOURCE = /^turn:([a-f0-9]{16})$/;

function turnLockPath(root, harness) {
  return path.join(root, '.00system', 'capture-state', `${harness}-turns.lock`);
}

function claimDir(root) {
  return path.join(root, TURN_CLAIM_DIR);
}

function claimsEnabled(root, strictPerms) {
  const dir = claimDir(root);
  if (!inspect(dir, 'dir')) return false;
  owned(dir, 'dir', strictPerms);
  return true;
}

function claimFile(root, harness, turnHash) {
  return path.join(claimDir(root), `${harness}-${turnHash}.json`);
}

function isRecordPath(value) {
  return typeof value === 'string' && RECORD_PATH.test(value);
}

// The vault-relative record paths claimed for one turn hash. Usually one; a turn id that repeats
// across sessions has one per session.
function readClaims(root, harness, turnHash, strictPerms) {
  const file = claimFile(root, harness, turnHash);
  try {
    if (!owned(file, 'file', strictPerms)) return [];
    const parsed = JSON.parse(readFile(file, CLAIM_MAX_BYTES, strictPerms));
    return parsed && Array.isArray(parsed.paths) ? parsed.paths.filter(isRecordPath) : [];
  } catch {
    return [];
  }
}

// Call with the harness turn lock held.
function addClaim(root, harness, turnHash, relative, strictPerms) {
  const paths = readClaims(root, harness, turnHash, strictPerms);
  if (paths.includes(relative)) return;
  paths.push(relative);
  const body = JSON.stringify({ schema: 1, paths: paths.slice(-CLAIM_MAX_PATHS) }) + '\n';
  publish(path.join(root, '.00system'), claimFile(root, harness, turnHash), body, true);
}

// Records published before the first sweep have no claim. The first sweep of a harness writes
// them once, then leaves this marker.
function backfillMarker(root, harness) {
  return path.join(claimDir(root), `${harness}.backfilled`);
}

function claimsBackfilled(root, harness, strictPerms) {
  return claimsEnabled(root, strictPerms) && Boolean(owned(backfillMarker(root, harness), 'file', strictPerms));
}

function markClaimsBackfilled(root, harness) {
  publish(path.join(root, '.00system'), backfillMarker(root, harness), '1\n', true);
}

// Every turn record of one harness in the vault, in any month: turn hash -> record paths.
function scanTurnClaims(root, harness, strictPerms) {
  const found = new Map();
  const events = path.join(root, 'sources', 'events');
  if (!inspect(events, 'dir')) return found;
  const name = new RegExp(`^${harness}-[a-f0-9]{12}-\\d{4,6}\\.md$`);
  for (const year of fs.readdirSync(events).sort()) {
    if (!/^\d{4}$/.test(year) || !inspect(path.join(events, year), 'dir')) continue;
    for (const month of fs.readdirSync(path.join(events, year)).sort()) {
      const dir = path.join(events, year, month);
      if (!/^\d{2}$/.test(month) || !inspect(dir, 'dir')) continue;
      for (const entry of fs.readdirSync(dir).sort()) {
        if (!name.test(entry)) continue;
        const relative = `sources/events/${year}/${month}/${entry}`;
        const record = readTurnRecord(root, relative, strictPerms);
        if (!record || !record.turnHash || record.metadata.harness !== harness) continue;
        if (!found.has(record.turnHash)) found.set(record.turnHash, []);
        found.get(record.turnHash).push(relative);
      }
    }
  }
  return found;
}

function turnHashOf(metadata) {
  for (const source of metadata.sources || []) {
    const match = TURN_SOURCE.exec(source);
    if (match) return match[1];
  }
  return null;
}

// Split a paired-turn body into what the person typed and what the assistant answered.
function splitRecord(doc) {
  const body = doc.lines.slice(doc.bodyAt + 1, -1).join('\n');
  const userHead = '## User\n\n';
  const assistantHead = /^## Assistant \([^)\n]*\)\n\n/;
  if (!body.startsWith(userHead)) {
    const head = assistantHead.exec(body);
    return { prompt: null, reply: head ? body.slice(head[0].length) : null };
  }
  const rest = body.slice(userHead.length);
  let cut = -1;
  const lenSource = (doc.metadata.sources || []).find(source => /^prompt-len:\d+$/.test(source));
  if (lenSource) {
    const length = Number(lenSource.slice('prompt-len:'.length));
    if (length <= rest.length) cut = length;
  }
  if (cut < 0) cut = rest.indexOf('\n\n## Assistant (');
  if (cut < 0) return { prompt: rest, reply: null };
  const tail = rest.slice(cut);
  const head = tail.startsWith('\n\n') ? assistantHead.exec(tail.slice(2)) : null;
  return { prompt: rest.slice(0, cut), reply: head ? tail.slice(2 + head[0].length) : null };
}

// Read one turn record. Returns null when it is missing or does not decode.
function readTurnRecord(root, relative, strictPerms) {
  try {
    const doc = decode(readFile(confinedPath(root, relative, strictPerms), MAX_FILE, strictPerms));
    return { relative, metadata: doc.metadata, turnHash: turnHashOf(doc.metadata), ...splitRecord(doc) };
  } catch {
    return null;
  }
}

module.exports = {
  TURN_CLAIM_DIR,
  turnLockPath,
  claimsEnabled,
  readClaims,
  addClaim,
  claimsBackfilled,
  markClaimsBackfilled,
  scanTurnClaims,
  turnHashOf,
  splitRecord,
  readTurnRecord,
};
