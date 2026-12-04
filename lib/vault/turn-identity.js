'use strict';

// Turn identity shared by the two writers of session turns: hook capture and the session sweep.
//
// A turn is one harness, one session and one turn id, all three in full. Both writers look for a
// turn only among the records of its own session, under that session's lock. Nothing is matched
// across sessions and nothing is matched by text: two sessions that reuse a turn id hold two
// turns, and two turns that say the same thing are two turns.

const { decode } = require('./schema');
const { MAX_FILE, readFile, confinedPath } = require('./files');

const TURN_SOURCE = /^turn:([a-f0-9]{16})$/;
const SWEEP_SOURCE = /^sweep:[a-z0-9_-]+$/;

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

// Whether the session sweep wrote the reply of this record: a record it imported whole, or a hook
// record it completed from the log.
function sweptReply(metadata) {
  return (metadata.sources || []).some(source => SWEEP_SOURCE.test(source));
}

// Read one turn record. Returns null when it is missing or does not decode.
function readTurnRecord(root, relative, strictPerms) {
  try {
    const raw = readFile(confinedPath(root, relative, strictPerms), MAX_FILE, strictPerms);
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
    return null;
  }
}

module.exports = {
  turnHashOf,
  splitRecord,
  sweptReply,
  readTurnRecord,
};
