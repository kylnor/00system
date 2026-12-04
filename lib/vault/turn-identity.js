'use strict';

// How the session sweep reads the turn records of one session.
//
// A turn is one harness, one session and one turn id, all three in full. The sweep looks for a
// turn only among the records of its own session. Nothing is matched across sessions and nothing
// is matched by text: two sessions that reuse a turn id hold two turns, and two turns that say the
// same thing are two turns.
//
// Hook capture does not load this file. The naming helpers below repeat the layout capture uses
// (`sources/events/YYYY/MM/<harness>-<session>-<seq>.md`, one lock file per session) so that the
// sweep can file its records beside the hook's without the hook knowing the sweep exists.

const fs = require('node:fs');
const path = require('node:path');
const { VaultError, decode, hash } = require('./schema');
const { MAX_FILE, owned, readFile, confinedPath } = require('./files');

const TURN_SOURCE = /^turn:([a-f0-9]{16})$/;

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

function buildTitle(harness, promptText, replyText) {
  const firstLine = (promptText || replyText || `${harness} turn`)
    .split('\n')
    .map(line => line.trim())
    .find(Boolean) || `${harness} turn`;
  const clean = firstLine.replace(/\s+/g, ' ');
  return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
}

function turnFileFor(harness, sessionShort, seq, ym) {
  if (!/^\d{4}\/\d{2}$/.test(ym)) throw new VaultError('Invalid capture month directory.');
  const id = `${harness}-${sessionShort}-${String(seq).padStart(4, '0')}`;
  return { id, relative: `sources/events/${ym}/${id}.md` };
}

// The lock hook capture takes for a session. The sweep holds it while it picks a file name.
function sessionLockPath(root, harness, sessionId) {
  return path.join(root, '.00system', 'capture-state', `${harness}-${hash(sessionId).slice(0, 16)}.lock`);
}

// Every record file of one session, in any month directory, and the highest sequence in use.
function sessionFiles(root, harness, sessionShort, strictPerms) {
  const eventsRoot = path.join(root, 'sources/events');
  const pattern = new RegExp(`^${harness.replace(/-/g, '\\-')}-${sessionShort}-(\\d{4})\\.md$`);
  let maxSeq = 0;
  const files = [];
  if (!owned(eventsRoot, 'dir', strictPerms)) return { maxSeq, files };
  for (const year of fs.readdirSync(eventsRoot, { withFileTypes: true })) {
    if (!year.isDirectory() || !/^\d{4}$/.test(year.name)) continue;
    const yearPath = path.join(eventsRoot, year.name);
    if (!owned(yearPath, 'dir', strictPerms)) continue;
    for (const month of fs.readdirSync(yearPath, { withFileTypes: true })) {
      if (!month.isDirectory() || !/^\d{2}$/.test(month.name)) continue;
      const monthPath = path.join(yearPath, month.name);
      if (!owned(monthPath, 'dir', strictPerms)) continue;
      for (const entry of fs.readdirSync(monthPath, { withFileTypes: true })) {
        const match = entry.isFile() ? pattern.exec(entry.name) : null;
        if (!match) continue;
        const seq = Number(match[1]);
        if (seq > maxSeq) maxSeq = seq;
        files.push({ seq, rel: `sources/events/${year.name}/${month.name}/${entry.name}` });
      }
    }
  }
  files.sort((a, b) => a.seq - b.seq);
  return { maxSeq, files };
}

// The frontmatter of a record whose body no longer decodes, for example one a person emptied.
function frontmatterOf(raw) {
  const lines = raw.replace(/\r\n/g, '\n').split('\n');
  const end = lines.indexOf('---', 1);
  if (lines[0] !== '---' || end < 2 || end > 40) return null;
  const metadata = {};
  try {
    for (const line of lines.slice(1, end)) {
      const field = /^([a-z_]+): (.+)$/.exec(line);
      if (!field) return null;
      metadata[field[1]] = JSON.parse(field[2]);
    }
  } catch {
    return null;
  }
  return Array.isArray(metadata.sources) && metadata.sources.every(source => typeof source === 'string') ? metadata : null;
}

// Read one turn record. Returns null when it is missing or its frontmatter does not read. A record
// whose frontmatter reads and whose body does not comes back with no prompt and no reply.
function readTurnRecord(root, relative, strictPerms) {
  let raw;
  try {
    raw = readFile(confinedPath(root, relative, strictPerms), MAX_FILE, strictPerms);
  } catch {
    return null;
  }
  try {
    const doc = decode(raw);
    return {
      relative,
      raw,
      metadata: doc.metadata,
      turnHash: turnHashOf(doc.metadata),
      body: doc.lines.slice(doc.bodyAt + 1, -1).join('\n'),
      ...splitRecord(doc),
    };
  } catch {
    const metadata = frontmatterOf(raw);
    return metadata ? { relative, raw, metadata, turnHash: turnHashOf(metadata), body: '', prompt: null, reply: null } : null;
  }
}

module.exports = {
  turnHashOf,
  splitRecord,
  readTurnRecord,
  buildTitle,
  turnFileFor,
  sessionLockPath,
  sessionFiles,
};
