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
//   delegated  the logs sit in the T3 Code provider layout (<data>/providers/antigravity/...) and
//              the state database maps the conversation to a thread another thread delegated.
//              Screened out as a sub-agent.
//   person     the state database maps it to a thread nobody delegated, or the logs are not in
//              the T3 Code provider layout at all.
//   unknown    the logs sit in the T3 Code provider layout and the state database does not list
//              the conversation, or is missing, locked, corrupt or of another shape. Imported and
//              marked `origin:unknown`. Never guessed to be a person.
// The state database is only read: one statement, so one read transaction, gives both the mapping
// and who was delegated. It is opened immutable when it has no journal beside it, so that reading
// it creates no `-wal` or `-shm` file. Beside a live write-ahead log it is opened read-only, which
// marks a reader slot in the `-shm` file that is already there and changes nothing else.
//
// It is read twice in a run: when the logs are discovered, and again once every log has been
// judged and before anything is written (`confirm`). A conversation is a person only when both
// reads say so. A second read that fails or says anything else makes it unknown. A delegation
// committed after the second read is not seen.

const fs = require('node:fs');
const path = require('node:path');

const TRANSCRIPT = path.join('.system_generated', 'logs', 'transcript_full.jsonl');
// Steps that say nothing about whether the turn is still working.
const PASSIVE = new Set(['SYSTEM_MESSAGE', 'CHECKPOINT']);
const T3_STATE = 'statev2.sqlite';
const THREAD_SOURCE_PREFIX = 't3-thread-id:';
const MAX_THREAD_ID_LENGTH = 240 - THREAD_SOURCE_PREFIX.length;

function normalizeThreadId(value) {
  if (typeof value !== 'string') return null;
  const trimmed = value.trim();
  if (!trimmed || trimmed.length > MAX_THREAD_ID_LENGTH) return null;
  if (!/^[\x21-\x7e]+$/.test(trimmed)) return null;
  return trimmed;
}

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

// The T3 Code data directory any of these places sits in, or null: <data>/providers/antigravity/...
// Every road to a place counts: the path it was reached by, each link on the way to it and from
// it, and where it really is. A link into, out of or through a T3 data directory is still inside it.
function t3DataDir(...places) {
  const starts = new Set();
  const queue = places.map(place => path.resolve(place));
  // Every directory on the way down is looked at too: a link in the middle of a path leads
  // somewhere just as a link at the end of it does.
  while (queue.length && starts.size < 256) {
    const at = queue.pop();
    if (starts.has(at)) continue;
    starts.add(at);
    let prefix = at;
    let rest = '';
    for (;;) {
      let target = null;
      try {
        target = fs.readlinkSync(prefix);
      } catch {
        // Not a link, or not there: this part of the path leads nowhere else.
      }
      if (target !== null) queue.push(path.resolve(path.dirname(prefix), target, rest));
      const parent = path.dirname(prefix);
      if (parent === prefix) break;
      rest = path.join(path.basename(prefix), rest);
      prefix = parent;
    }
  }
  for (const place of places) {
    try {
      starts.add(fs.realpathSync(place));
    } catch {
      // A place that cannot be resolved is judged by its paths alone.
    }
  }
  for (const start of starts) {
    let dir = start;
    for (let depth = 0; dir && depth < 12; depth++) {
      const parent = path.dirname(dir);
      if (parent === dir) break;
      // The layout alone decides, whatever the directory is called and whether or not its
      // database is there: a missing database means unknown, not a person.
      if (path.basename(dir) === 'providers') return parent;
      dir = parent;
    }
  }
  return null;
}

// conversation id -> { delegated: boolean, threadId: string | null }.
// `threadId` is non-null only when every row for the conversation agrees on one valid thread_id.
// Null when the database is missing or cannot be read: then nothing is known, and nothing guessed.
function t3Threads(dataDir) {
  const file = path.join(dataDir, T3_STATE);
  const has = suffix => Boolean(fs.statSync(file + suffix, { throwIfNoEntry: false }));
  const inode = suffix => fs.statSync(file + suffix, { throwIfNoEntry: false })?.ino;
  let db = null;
  let immutable = false;
  try {
    // Every look at the file is inside the try: one that is refused means unknown, like any
    // other read that fails, and never ends the sweep.
    if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) return null;
    const before = fs.statSync(file);
    const sidecars = [inode('-wal'), inode('-shm')];
    const { DatabaseSync } = require('node:sqlite');
    if (!has('-wal') && !has('-journal')) {
      immutable = true;
      // Nothing is writing it: read the file as it is, with no lock and no sidecar files.
      db = new DatabaseSync(`file:${encodeURI(file).replace(/[?#]/g, encodeURIComponent)}?immutable=1`, { readOnly: true });
    } else if (has('-wal') && has('-shm')) {
      // A live write-ahead log: its sidecar files are already there, so a reader adds none.
      db = new DatabaseSync(file, { readOnly: true });
    } else {
      // Mid-transaction or half set up. Reading it could create files or see half a write.
      return null;
    }
    // One statement is one read transaction: the mapping, thread id and who was delegated are the
    // same snapshot, so a write between two reads cannot turn a delegated thread into a person.
    const rows = db.prepare(
      "SELECT json_extract(p.payload_json, '$.nativeThreadRef.nativeId') AS native, " +
      "CASE WHEN typeof(p.thread_id) = 'text' AND instr(CAST(p.thread_id AS BLOB), x'00') = 0 THEN p.thread_id END AS thread_id, " +
      'EXISTS(SELECT 1 FROM orchestration_v2_projection_subagents s ' +
      'WHERE CAST(s.child_thread_id AS TEXT) = CAST(p.thread_id AS TEXT)) AS delegated ' +
      "FROM orchestration_v2_projection_provider_threads p WHERE p.provider = 'antigravity'",
    ).all();
    if (immutable) {
      // An immutable read takes no lock. If a writer showed up meanwhile, what was read is not
      // trusted.
      const after = fs.statSync(file);
      if (has('-wal') || has('-journal') || after.size !== before.size || after.mtimeMs !== before.mtimeMs || after.ino !== before.ino || after.dev !== before.dev || after.ctimeMs !== before.ctimeMs) return null;
    } else if (inode('-wal') !== sidecars[0] || inode('-shm') !== sidecars[1]) {
      // The sidecar files are not the ones that were there: the writer went away around the open.
      return null;
    }
    const threads = new Map();
    for (const row of rows) {
      if (typeof row.native !== 'string' || !row.native) continue;
      const tid = normalizeThreadId(row.thread_id);
      const prev = threads.get(row.native);
      if (!prev) {
        threads.set(row.native, { delegated: Boolean(row.delegated), threadId: tid });
      } else {
        prev.delegated = prev.delegated || Boolean(row.delegated);
        if (prev.threadId !== tid) prev.threadId = null;
      }
    }
    return threads;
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
    const brainData = t3DataDir(brain);
    for (const dir of conversations) {
      const file = path.join(dir, TRANSCRIPT);
      if (!fs.statSync(file, { throwIfNoEntry: false })?.isFile()) continue;
      // The log can be linked in from a T3 data directory under a brain that is not in one.
      const dataDir = brainData || t3DataDir(dir, path.dirname(path.dirname(file)), path.dirname(file), file);
      if (dataDir && !states.has(dataDir)) states.set(dataDir, t3Threads(dataDir));
      const threads = dataDir ? states.get(dataDir) : null;
      const sessionId = path.basename(dir);
      let origin = 'person';
      let threadId = null;
      if (children.has(sessionId)) {
        origin = 'spawned';
      } else if (dataDir) {
        const entry = threads ? threads.get(sessionId) : null;
        if (!entry) {
          origin = 'unknown';
        } else if (entry.delegated) {
          origin = 'delegated';
        } else {
          origin = 'person';
          threadId = entry.threadId;
        }
      }
      found.push({ file, sessionId, subagent: origin === 'spawned' || origin === 'delegated', origin, dataDir, threadId });
    }
  }
  return found;
}

// The second look at the state database, after every log was judged and before anything is
// written. Whoever the first look called a person stays one only when this look agrees; the
// resolved T3 thread id is kept only when both reads agree on it too.
function confirm(found) {
  const states = new Map();
  for (const info of found) {
    if (info.origin !== 'person' || !info.dataDir) continue;
    if (!states.has(info.dataDir)) states.set(info.dataDir, t3Threads(info.dataDir));
    const threads = states.get(info.dataDir);
    const entry = threads ? threads.get(info.sessionId) : null;
    if (!entry || entry.delegated) {
      info.origin = 'unknown';
      info.threadId = null;
    } else if (entry.threadId !== info.threadId) {
      info.threadId = null;
    }
  }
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

// What the person typed, '' when that cannot be told. Properly nested injected blocks go first,
// so a request tag inside one is never taken for what was typed. Then exactly one request block
// has to be there, with nothing torn around it: an injected opener or closer left outside the
// request, a request tag with no partner, or a second request tag means the typed part is not
// known, and nothing is kept. What is torn inside the request is for the prompt screen.
// The request tag is matched in its own exact letters: T3 Code puts a lower-case request block
// inside it, and taking that one's closer for the outer closer would tear every such prompt.
const REQUEST = /<USER_REQUEST\s*>([\s\S]*?)<\/USER_REQUEST\s*>/;
const REQUEST_TAG = /<\/?USER_REQUEST\b/;
// T3 Code wraps what was typed once more inside the request: its own instructions, then a
// lower-case request block, then whole blocks of runtime notes and nothing else. Only that exact
// shape is unwrapped, each tag there once; any other shape keeps the whole request, so nothing
// typed around the block is lost. What is thrown away is screened first: an injected opener or
// closer left in it says the typed part is not where it seems, and nothing is kept.
const T3_WRAP = /^\s*<t3_code_instructions>([\s\S]*?)<\/t3_code_instructions>\s*<user_request>([\s\S]*?)<\/user_request>([\s\S]*)$/;
const T3_TRAIL_OPEN = /^\s*<(runtime_info|workspace_folders|attached_files|attachments|file_attachments)>/;
function trailingBlocksOnly(tail) {
  let rest = tail;
  while (rest.trim()) {
    const open = T3_TRAIL_OPEN.exec(rest);
    if (!open) return false;
    const tag = open[1];
    const afterOpen = rest.slice(open[0].length);
    const closeTag = `</${tag}>`;
    const closeIdx = afterOpen.indexOf(closeTag);
    if (closeIdx < 0) return false;
    if (afterOpen.slice(0, closeIdx).includes(`<${tag}>`)) return false;
    rest = afterOpen.slice(closeIdx + closeTag.length);
  }
  return true;
}
function unwrapped(request, tools) {
  const match = T3_WRAP.exec(request);
  if (!match) return request;
  const count = pattern => (request.match(pattern) || []).length;
  if (count(/<\/?t3_code_instructions\b/gi) !== 2 || count(/<\/?user_request\b/gi) !== 2) return request;
  if (!trailingBlocksOnly(match[3])) return request;
  if (tools.torn(match[1]) || tools.torn(match[3])) return '';
  return match[2];
}
// What a response said last. A part that is neither text nor thinking is work done inside the
// response, and text before it is narration around that work: only what follows the last such
// part can be the answer.
function lastSaid(content) {
  if (!Array.isArray(content)) return textOf(content);
  const work = content.findLastIndex(part => part && typeof part === 'object' && part.type !== 'text' && part.type !== 'thinking');
  return textOf(content.slice(work + 1));
}
function typedRequest(content, tools) {
  const text = tools.pairs(textOf(content));
  if (text === null) return '';
  const match = REQUEST.exec(text);
  if (!match) return REQUEST_TAG.test(text) ? '' : text;
  const outside = `${text.slice(0, match.index)} ${text.slice(match.index + match[0].length)}`;
  if (tools.torn(outside) || REQUEST_TAG.test(outside) || REQUEST_TAG.test(match[1])) return '';
  return unwrapped(match[1], tools);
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
          prompts: [tools.prompt(typedRequest(obj.content, tools))],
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
      const text = lastSaid(obj.content);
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

module.exports = { name: 'antigravity', alias: 'antigravity', defaultSources, discover, confirm, createParser };
