'use strict';

// Antigravity conversation transcripts:
//   <brain>/<conversation-id>/.system_generated/logs/transcript_full.jsonl
//
// One step per line: { step_index, type, status, created_at, content?, thinking?, tool_calls? }.
// A turn opens on a USER_INPUT step. Thinking, tool calls, tool output, system messages and
// checkpoints are read past and never kept. The sibling transcript.jsonl is the same stream with
// long fields cut, so it is ignored.
//
// Final answer marker: the log has no explicit one. A reply is a PLANNER_RESPONSE with status
// DONE, typed text and no tool calls, and only when no later step of the turn did more work or
// reported an error. A response that is still RUNNING, or that carries tool calls, is narration.
// A GENERIC step that is DONE and carries no tool calls, right after such a reply, is bookkeeping
// and leaves the reply standing. Every other GENERIC step is tool work.
//
// Who started a conversation (`origin`):
//   spawned    a parent conversation spawned it natively: it is listed in the parent's
//              .system_generated/subagents/*.json. Screened out as a sub-agent.
//   delegated  the logs sit in a T3 Code data directory and its state database maps the
//              conversation to a thread another thread delegated. Screened out as a sub-agent.
//   person     the state database maps it to a thread nobody delegated, or the logs are not in a
//              T3 Code data directory at all.
//   unknown    the logs sit in a T3 Code data directory and the state database does not list the
//              conversation, or could not be read. Imported and marked `origin:unknown`.
// The state database is opened read-only and only thread ids are read from it.

const fs = require('node:fs');
const path = require('node:path');

const TRANSCRIPT = path.join('.system_generated', 'logs', 'transcript_full.jsonl');
// Steps that say nothing about whether the turn is still working.
const PASSIVE = new Set(['SYSTEM_MESSAGE', 'CHECKPOINT']);
const T3_STATE = 'statev2.sqlite';

function defaultSources(home) {
  return [
    path.join(home, '.t3', 'userdata', 'providers', 'antigravity'),
    path.join(home, '.gemini', 'antigravity'),
  ];
}

function subdirs(dir) {
  try {
    return fs.readdirSync(dir, { withFileTypes: true })
      .filter(entry => entry.isDirectory())
      .map(entry => path.join(dir, entry.name))
      .sort();
  } catch {
    return [];
  }
}

function isBrain(dir) {
  return subdirs(dir).some(child => fs.existsSync(path.join(child, TRANSCRIPT)));
}

// Accept a brain directory, an install directory, or the directory that holds every install.
function brainDirs(sourceDir) {
  const candidates = [
    sourceDir,
    path.join(sourceDir, 'brain'),
    path.join(sourceDir, 'antigravity-acp', 'brain'),
    ...subdirs(sourceDir).flatMap(child => [path.join(child, 'antigravity-acp', 'brain'), path.join(child, 'brain')]),
  ];
  const seen = new Set();
  return candidates.filter(dir => {
    if (seen.has(dir)) return false;
    seen.add(dir);
    return isBrain(dir);
  });
}

function spawnedChildren(conversationDir) {
  const ids = [];
  const dir = path.join(conversationDir, '.system_generated', 'subagents');
  let names;
  try {
    names = fs.readdirSync(dir);
  } catch {
    return ids;
  }
  for (const name of names) {
    if (!name.endsWith('.json')) continue;
    try {
      const file = path.join(dir, name);
      if (fs.statSync(file).size > 1024 * 1024) continue;
      const parsed = JSON.parse(fs.readFileSync(file, 'utf8'));
      if (parsed && typeof parsed.conversationId === 'string') ids.push(parsed.conversationId);
    } catch {
      // An unreadable descriptor only means that child cannot be recognized from it.
    }
  }
  return ids;
}

// The T3 Code data directory a brain sits in, or null: <data>/providers/antigravity/...
function t3DataDir(brain) {
  let dir = path.resolve(brain);
  for (let depth = 0; depth < 8; depth++) {
    const parent = path.dirname(dir);
    if (parent === dir) return null;
    if (path.basename(dir) === 'providers') {
      const known = path.basename(parent) === 'userdata' || fs.existsSync(path.join(parent, T3_STATE));
      return known ? parent : null;
    }
    dir = parent;
  }
  return null;
}

// conversation id -> whether any thread it is mapped to was delegated by another thread.
// Null when the database is missing or cannot be read: then nothing is known, and nothing guessed.
function t3Threads(dataDir) {
  const file = path.join(dataDir, T3_STATE);
  if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) return null;
  let db = null;
  try {
    const { DatabaseSync } = require('node:sqlite');
    db = new DatabaseSync(file, { readOnly: true });
    const children = new Set();
    for (const row of db.prepare(
      'SELECT child_thread_id AS id FROM orchestration_v2_projection_subagents WHERE child_thread_id IS NOT NULL',
    ).iterate()) children.add(String(row.id));
    const delegated = new Map();
    for (const row of db.prepare(
      "SELECT thread_id AS thread, json_extract(payload_json, '$.nativeThreadRef.nativeId') AS native " +
      "FROM orchestration_v2_projection_provider_threads WHERE provider = 'antigravity'",
    ).iterate()) {
      if (typeof row.native !== 'string' || !row.native) continue;
      delegated.set(row.native, Boolean(delegated.get(row.native)) || children.has(String(row.thread)));
    }
    return delegated;
  } catch {
    return null;
  } finally {
    try {
      if (db) db.close();
    } catch {
      // Nothing was written, so there is nothing to lose on a failed close.
    }
  }
}

function discover(sourceDir) {
  const found = [];
  const states = new Map();
  for (const brain of brainDirs(sourceDir)) {
    const conversations = subdirs(brain);
    const children = new Set(conversations.flatMap(spawnedChildren));
    const dataDir = t3DataDir(brain);
    if (dataDir && !states.has(dataDir)) states.set(dataDir, t3Threads(dataDir));
    const threads = dataDir ? states.get(dataDir) : null;
    for (const dir of conversations) {
      const file = path.join(dir, TRANSCRIPT);
      if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) continue;
      const sessionId = path.basename(dir);
      let origin = 'person';
      if (children.has(sessionId)) origin = 'spawned';
      else if (dataDir) origin = !threads || !threads.has(sessionId) ? 'unknown' : threads.get(sessionId) ? 'delegated' : 'person';
      found.push({ file, sessionId, subagent: origin === 'spawned' || origin === 'delegated', origin });
    }
  }
  return found;
}

// Typed text only: a string, or the parts of an array that are plain text. Thinking and tool
// result parts are dropped, never joined in.
function textOf(content) {
  if (typeof content === 'string') return content;
  if (!Array.isArray(content)) return '';
  return content
    .filter(part => part && typeof part === 'object' && part.type === 'text' && typeof part.text === 'string')
    .map(part => part.text)
    .join('\n');
}

function typedRequest(content) {
  const text = textOf(content);
  const match = /<USER_REQUEST>([\s\S]*?)<\/USER_REQUEST>/.exec(text);
  return match ? match[1] : text;
}

function createParser(info, tools) {
  const turns = [];
  let current = null;
  // A row that could not be read before any turn belongs to the turn that opens next.
  let early = false;

  const parser = {
    subagent: Boolean(info && info.subagent),
    gap() {
      if (current) current.indeterminate = true;
      else early = true;
    },
    push(obj) {
      if (typeof obj.type !== 'string') return;
      if (obj.type === 'USER_INPUT') {
        current = {
          turnId: `${obj.step_index}:${obj.created_at}`,
          eventAt: obj.created_at,
          prompts: [tools.prompt(typedRequest(obj.content))],
          reply: null,
          indeterminate: early,
        };
        early = false;
        turns.push(current);
        return;
      }
      if (!current || PASSIVE.has(obj.type)) return;
      const calls = Array.isArray(obj.tool_calls) && obj.tool_calls.length > 0;
      // Bookkeeping after the answer: it did no work, so the answer still stands.
      if (obj.type === 'GENERIC' && obj.status === 'DONE' && !calls && current.reply) return;
      // Any other step is work or an error: whatever was said before it was not the final answer.
      current.reply = null;
      if (obj.type !== 'PLANNER_RESPONSE') return;
      const text = textOf(obj.content);
      if (!text.trim()) return;
      const handle = tools.reply(text);
      if (obj.status === 'DONE' && !calls) current.reply = handle;
    },
    finish() {
      return { sessionId: info ? info.sessionId : null, subagent: parser.subagent, turns };
    },
  };
  return parser;
}

module.exports = { name: 'antigravity', alias: 'antigravity', defaultSources, discover, createParser };
