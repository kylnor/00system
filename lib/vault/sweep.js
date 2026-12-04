'use strict';

// Session sweep: import conversation turns from the native session logs that agent CLIs already
// write to disk. Capture then no longer depends on a per-harness hook being installed and trusted.
//
// The sweep never writes to a source log, never opens a network connection, and writes records in
// the same shape and layout as hook capture, marked with `source_channel: "import"`.
//
// A turn is one harness, one session and one turn id, all three in full (see turn-identity.js).
// The sweep looks for a turn only among the records of its own session, under that session's
// capture lock. Nothing is matched across sessions and nothing is matched by text.
//
// What the sweep does with a turn that has a final reply in the log:
//   no record of it          import it
//   a complete hook record   leave it: the hook captured the turn
//   an import, same reply    leave it
//   an import, other reply   write a new record marked `revision-of:` the first, never a rewrite
//   a staged hook record     complete that record from the log, as the hook's Stop would have
//
// A log is read in two passes so that memory does not grow with its text. The first pass keeps
// only a digest and a few flags for each message. The second pass picks up the text of the turns
// that will be written, a bounded batch at a time, and is checked against the first.
//
// The per-file cursor under `.00system/sweep-state/` only saves the work of parsing unchanged
// logs. It names the records it stands for, and is ignored when one of them is gone or is no
// longer that turn.

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { VaultError, MAX_CAPTURE_CHARS, hash, encode, decode, credential, slug } = require('./schema');
const { MAX_FILE, IS_POSIX, ensureDir, owned, inspect, readFile, publish, confinedPath, openRoot, syncDir } = require('./files');
const { policyAt } = require('./review');
const { monthDirFor } = require('./store');
const {
  withFileLock, normalizeHarnessName, isWorkerOrSubagent, isTrivialPair, buildTitle,
  deriveTurnIdentity, lockFilePath, withSessionLock, scanSessionFilesOnDisk,
  withCaptureLedgerLock, writeLedgerLineLocked, readCaptureLedgerSnapshot,
} = require('./capture');
const { readTurnRecord, sweptReply } = require('./turn-identity');

// One adapter per harness. Adding a harness means adding a file here; the core does not change.
const ADAPTERS = {
  gemini: require('./sweep/gemini'),
  codex: require('./sweep/codex'),
  antigravity: require('./sweep/antigravity'),
};
const ADAPTER_NAMES = Object.keys(ADAPTERS);

const SWEEP_STATE_DIR = '.00system/sweep-state';
const STATE_MAX_BYTES = 2 * 1024 * 1024;
const READ_CHUNK = 1024 * 1024;
const MAX_LINE_BYTES = 16 * 1024 * 1024;
const MAX_SEQ = 9999;
// A log touched this recently may still be mid-turn: leave its last turn for the next sweep.
const DEFAULT_QUIET_MS = 60_000;
// Text held in memory at once while writing records.
const BATCH_CHARS = 4 * 1024 * 1024;
// Turns written under one hold of the capture locks, so a hook never waits long behind a sweep.
const BATCH_TURNS = 50;
const TRUNCATED = '\n\n[truncated]';
const RECORD_PATH = /^sources\/events\/\d{4}\/\d{2}\/[a-z0-9-]+\.md$/;

// Blocks a harness injects around or instead of what the person typed.
const INJECTED_TAGS = [
  'session_context', 'hook_context', 'environment_context', 'user_instructions', 'system-reminder',
  'ADDITIONAL_METADATA', 'USER_SETTINGS_CHANGE',
];
const TAGS = INJECTED_TAGS.join('|');
// A block that holds no other injected block: removing these first unwinds nesting from the inside.
const INJECTED_INNERMOST = new RegExp(`<(${TAGS})>(?:(?!<(?:${TAGS})>)[\\s\\S])*?</\\1>`, 'g');
const INJECTED_BLOCK = new RegExp(`<(${TAGS})>[\\s\\S]*?</\\1>`, 'g');
const INJECTED_OPEN = new RegExp(`^<(${TAGS})>`);
const STRIP_PASSES = 64;
const REPLY_SOURCE = /^reply:([a-f0-9]{32})$/;

function resolveAdapter(name) {
  const key = String(name || '').toLowerCase();
  if (!Object.hasOwn(ADAPTERS, key)) {
    throw new VaultError(`Unsupported sweep harness: ${name}. Use one of: ${ADAPTER_NAMES.join(', ')}.`);
  }
  const adapter = ADAPTERS[key];
  // An adapter either names a harness the capture alias table already knows, or its own.
  const harness = adapter.harness || normalizeHarnessName(adapter.alias || key);
  return { adapter, harness };
}

function expandHome(value) {
  if (value === '~') return os.homedir();
  if (value.startsWith('~/')) return path.join(os.homedir(), value.slice(2));
  return value;
}

// Read a JSONL file one line at a time through a fixed buffer. Never loads the file whole.
// A line that is not valid JSON is counted and skipped. A line longer than the cap is counted and
// dropped, wherever its newline falls. An unterminated final line that does not parse is reported
// as a partial tail: the writer is probably mid-append. Reads at most `limit` bytes.
// `onGap` is called, in stream order, for every row that was there and could not be read.
function readJsonLines(file, onObject, shouldStop, limit = Infinity, onGap = null) {
  const stats = { malformed: 0, oversized: 0, partialTail: false, stopped: false };
  const fd = fs.openSync(file, fs.constants.O_RDONLY);
  try {
    const chunk = Buffer.allocUnsafe(READ_CHUNK);
    let pending = [];
    let pendingBytes = 0;
    let dropping = false;
    let remaining = limit;

    const emit = (buffer, terminated) => {
      if (!buffer.length) return;
      let value;
      try {
        value = JSON.parse(buffer.toString('utf8'));
      } catch {
        if (terminated) {
          stats.malformed++;
          if (onGap) onGap();
        } else {
          stats.partialTail = true;
        }
        return;
      }
      if (value && typeof value === 'object' && !Array.isArray(value)) onObject(value);
    };

    while (remaining > 0) {
      const read = fs.readSync(fd, chunk, 0, Math.min(READ_CHUNK, remaining), null);
      if (read === 0) break;
      remaining -= read;
      const view = chunk.subarray(0, read);
      let start = 0;
      while (start < read) {
        const newline = view.indexOf(0x0a, start);
        const piece = view.subarray(start, newline === -1 ? read : newline);
        if (!dropping && pendingBytes + piece.length > MAX_LINE_BYTES) {
          dropping = true;
          pending = [];
        }
        if (newline === -1) {
          // No newline in the rest of this chunk: carry it over.
          if (!dropping) {
            pendingBytes += piece.length;
            pending.push(Buffer.from(piece));
          }
          break;
        }
        if (dropping) {
          stats.oversized++;
          if (onGap) onGap();
        } else if (pending.length) {
          pending.push(Buffer.from(piece));
          emit(Buffer.concat(pending), true);
        } else {
          emit(piece, true);
        }
        pending = [];
        pendingBytes = 0;
        dropping = false;
        start = newline + 1;
        if (shouldStop && shouldStop()) {
          stats.stopped = true;
          return stats;
        }
      }
    }
    if (dropping) {
      stats.oversized++;
      stats.partialTail = true;
      if (onGap) onGap();
    } else if (pending.length) {
      emit(Buffer.concat(pending), false);
    }
    return stats;
  } finally {
    fs.closeSync(fd);
  }
}

// Returns the typed part of a prompt, or '' when the whole message was injected by the harness.
function stripInjected(value) {
  if (typeof value !== 'string') return '';
  let text = value;
  if (text.includes('<')) {
    // Innermost blocks first, until none is left, so a block nested in another goes with it.
    // Then whatever still pairs up. Text that will not come to rest is treated as injected.
    for (const pattern of [INJECTED_INNERMOST, INJECTED_BLOCK]) {
      let passes = 0;
      for (;;) {
        const next = text.replace(pattern, '');
        if (next === text) break;
        text = next;
        if (++passes >= STRIP_PASSES) return '';
      }
    }
  }
  const stripped = text.trim();
  if (INJECTED_OPEN.test(stripped)) return '';
  return stripped;
}

// The first 32 hex characters of the sha256, as a string of its own. A slice of the full hex
// string would keep the whole of it alive, and one of these is held for every message of a log.
function digest32(text) {
  return createHash('sha256').update(text).digest().toString('hex', 0, 16);
}

function clip(text) {
  return text.length > MAX_CAPTURE_CHARS ? (text.slice(0, MAX_CAPTURE_CHARS) + TRUNCATED).toWellFormed() : text;
}

// What an adapter gets in place of message text. `prompt` and `reply` take the raw text of one
// message and hand back a small handle. Everything the sweep decides from the text (empty,
// possible credential, trivial) is decided here on the full text, before any truncation. The text
// itself is kept only for the ordinals named in `wanted`, already clipped to the capture limit.
function createTextTools(wanted) {
  let ordinal = 0;
  const kept = new Map();
  const make = (raw, typed) => {
    const n = ordinal++;
    let text = typeof raw === 'string' ? raw : '';
    if (typed) text = stripInjected(text);
    text = text.replace(/\0/g, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim().toWellFormed();
    const digest = digest32(text);
    const clipped = clip(text);
    if (wanted && wanted.has(n)) kept.set(n, { digest, text: clipped });
    return {
      n,
      empty: !text,
      credential: Boolean(text) && credential.test(text),
      digest,
      clipDigest: clipped === text ? digest : digest32(clipped),
      len: text.length,
      // Short and free of anything that reads like a decision, a path or a link.
      plain: isTrivialPair('', text),
    };
  };
  return { prompt: raw => make(raw, true), reply: raw => make(raw, false), kept };
}

function toIso(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const ms = typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const date = new Date(ms);
  if (!Number.isFinite(date.getTime())) return null;
  const year = date.getUTCFullYear();
  if (year < 2000 || year > 9999) return null;
  return date.toISOString();
}

// What is already on disk for one session, by turn hash.
//   hook      a complete record the hook wrote whole
//   first     the first complete record of the turn, whoever wrote it
//   replies   the replies the sweep has written for the turn, by digest
//   inFlight  a staged hook record: a prompt whose Stop has not arrived
// A reply that was filed without its prompt is not a turn and is not listed.
function loadSessionIndex(root, harness, sessionShort, strictPerms) {
  const scan = scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms);
  const turns = new Map();
  for (const file of scan.files) {
    const record = readTurnRecord(root, file.rel, strictPerms);
    if (!record || !record.turnHash || record.metadata.harness !== harness) continue;
    let entry = turns.get(record.turnHash);
    if (!entry) turns.set(record.turnHash, entry = { hook: null, first: null, replies: new Map(), inFlight: null });
    if (record.metadata.status === 'in_flight') {
      if (!entry.inFlight) entry.inFlight = file.rel;
      continue;
    }
    if (record.prompt === null) continue;
    if (sweptReply(record.metadata)) {
      const tagged = (record.metadata.sources || []).map(source => REPLY_SOURCE.exec(source)).find(Boolean);
      const digest = tagged ? tagged[1] : hash(record.reply || '').slice(0, 32);
      if (!entry.replies.has(digest)) entry.replies.set(digest, file.rel);
    } else if (!entry.hook) {
      entry.hook = file.rel;
    }
    if (!entry.first) {
      entry.first = { id: record.metadata.id, rel: file.rel, channel: record.metadata.source_channel || 'hook_turn' };
    }
  }
  return { maxSeq: scan.maxSeq, turns };
}

function stateDirAt(root, relative, strictPerms, create) {
  const dir = path.join(root, relative);
  const existing = inspect(dir, 'dir');
  if (existing) {
    owned(dir, 'dir', strictPerms);
    return dir;
  }
  if (!create) return null;
  fs.mkdirSync(dir, IS_POSIX ? { mode: 0o700 } : undefined);
  syncDir(path.dirname(dir));
  return dir;
}

function readCursor(file, strictPerms) {
  if (!owned(file, 'file', strictPerms)) return null;
  try {
    const parsed = JSON.parse(readFile(file, STATE_MAX_BYTES, strictPerms));
    if (!parsed || parsed.schema !== 2 || typeof parsed.size !== 'number' || typeof parsed.mtime_ms !== 'number') return null;
    return parsed;
  } catch (error) {
    if (error instanceof VaultError) throw error;
    return null;
  }
}

function sameFile(a, b) {
  return a.size === b.size && a.mtimeMs === b.mtimeMs;
}

function sweepSessions(rootInput, options = {}) {
  const { adapter, harness } = resolveAdapter(options.harness);
  const dryRun = Boolean(options.dryRun);
  const env = options.env || process.env;
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const quietMs = Number.isFinite(options.quietMs) ? options.quietMs : DEFAULT_QUIET_MS;

  let sinceMs = null;
  if (options.since !== undefined && options.since !== null) {
    sinceMs = Date.parse(String(options.since));
    if (!Number.isFinite(sinceMs)) throw new VaultError('`--since` must be an ISO date, for example 2026-01-31 or 2026-01-31T00:00:00Z.');
  }
  if (options.caller !== undefined && options.caller !== null && !slug.safeParse(options.caller).success) {
    throw new VaultError('`--caller` must be a lowercase name (a-z, 0-9, _, -).');
  }

  let sourceDirs;
  if (options.source) {
    const explicit = path.resolve(expandHome(String(options.source)));
    const stat = fs.statSync(explicit, { throwIfNoEntry: false });
    if (!stat || !stat.isDirectory()) throw new VaultError('`--source` is not a directory.');
    sourceDirs = [explicit];
  } else {
    sourceDirs = adapter.defaultSources(os.homedir())
      .filter(dir => fs.statSync(dir, { throwIfNoEntry: false })?.isDirectory());
  }

  const { root, strictPerms } = openRoot(rootInput, !dryRun);
  const policy = policyAt(root, strictPerms);
  const runtime = path.join(root, '.00system');
  const synthId = options.caller || policy.callers.find(c => !c.revoked && !c.worker && !c.hook)?.synth || 'assistant';

  // What a turn was counted as: a new import, a revision of an import, a completed hook record.
  const COUNT = dryRun
    ? { import: 'would_import', revise: 'would_revise', complete: 'would_complete' }
    : { import: 'imported', revise: 'revised', complete: 'completed' };
  const result = {
    state: 'ok',
    harness: adapter.name,
    record_harness: harness,
    dry_run: dryRun,
    sessions: { seen: 0, swept: 0, unchanged: 0, subagent: 0, changed: 0, failed: 0 },
    turns: { [COUNT.import]: 0, [COUNT.revise]: 0, [COUNT.complete]: 0, skipped: 0 },
    skipped: {},
    lines: { malformed: 0, oversized: 0, partial_tail: 0 },
  };
  const skip = reason => {
    result.turns.skipped++;
    result.skipped[reason] = (result.skipped[reason] || 0) + 1;
  };

  // The worker screen capture applies to the environment applies here too.
  if (isWorkerOrSubagent({}, env)) {
    return { ...result, state: 'skipped', reason: 'worker_or_subagent' };
  }

  // A dry run publishes nothing, so it remembers what it would have published: without that, a
  // session spread over two logs would be counted twice where a real run writes it once.
  const dry = new Map();
  const dryFor = sessionShort => {
    if (!dry.has(sessionShort)) dry.set(sessionShort, { maxSeq: 0, turns: new Map() });
    return dry.get(sessionShort);
  };
  const sessionIndex = sessionShort => {
    const index = loadSessionIndex(root, harness, sessionShort, strictPerms);
    const pretend = dryRun ? dry.get(sessionShort) : null;
    if (pretend) {
      index.maxSeq = Math.max(index.maxSeq, pretend.maxSeq);
      for (const [turnHash, seen] of pretend.turns) {
        let entry = index.turns.get(turnHash);
        if (!entry) index.turns.set(turnHash, entry = { hook: null, first: null, replies: new Map(), inFlight: null });
        if (!entry.first) entry.first = { id: seen.id, rel: null, channel: seen.channel };
        for (const digest of seen.replies) if (!entry.replies.has(digest)) entry.replies.set(digest, null);
      }
    }
    return index;
  };
  const remember = (index, sessionShort, turn, id, relative, channel) => {
    let entry = index.turns.get(turn.turnHash);
    if (!entry) index.turns.set(turn.turnHash, entry = { hook: null, first: null, replies: new Map(), inFlight: null });
    if (!entry.first) entry.first = { id, rel: relative, channel };
    entry.replies.set(turn.reply.clipDigest, relative);
    if (dryRun) {
      const pretend = dryFor(sessionShort);
      if (!pretend.turns.has(turn.turnHash)) pretend.turns.set(turn.turnHash, { id, channel, replies: new Set() });
      pretend.turns.get(turn.turnHash).replies.add(turn.reply.clipDigest);
    }
  };

  // What to do with a turn of the log, given the records of its own session.
  const classify = (index, turn) => {
    const entry = index.turns.get(turn.turnHash);
    if (!entry) return { kind: 'import' };
    if (entry.hook) return { kind: 'skip', reason: 'already_captured', rel: entry.hook };
    if (entry.first) {
      if (entry.replies.has(turn.reply.clipDigest)) {
        return {
          kind: 'skip',
          reason: entry.first.channel === 'import' ? 'already_imported' : 'already_captured',
          rel: entry.replies.get(turn.reply.clipDigest),
        };
      }
      // The log now ends this turn with a different reply. Loss is worse than a duplicate.
      return { kind: 'revise', of: entry.first.id };
    }
    if (entry.inFlight) return { kind: 'complete', rel: entry.inFlight };
    return { kind: 'import' };
  };

  // Every value of a record is screened as it will sit on disk, frontmatter included, and the
  // prompt as one joined text. A dry run applies the same checks and gives the same reasons.
  const flawOf = encoded => {
    if (Buffer.byteLength(encoded, 'utf8') > MAX_FILE) return 'too_large';
    try {
      decode(encoded);
    } catch {
      return 'invalid_record';
    }
    return credential.test(encoded) ? 'possible_credential' : null;
  };

  const run = stateDir => {
    for (const sourceDir of sourceDirs) {
      for (const info of adapter.discover(sourceDir)) {
        result.sessions.seen++;
        if (info.origin) {
          if (!result.origins) result.origins = {};
          result.origins[info.origin] = (result.origins[info.origin] || 0) + 1;
        }
        try {
          sweepFile(info, stateDir);
        } catch (error) {
          // Vault safety errors stop the sweep. A bad source file only costs that file.
          if (error instanceof VaultError) throw error;
          result.sessions.failed++;
        }
      }
    }
  };

  // Second pass over a log: the clipped text of the named turns, or null when the log is no
  // longer the one the first pass read.
  const readTexts = (info, turns, before) => {
    const wanted = new Map();
    for (const turn of turns) {
      for (const handle of [...turn.prompts, turn.reply]) wanted.set(handle.n, handle.digest);
    }
    const tools = createTextTools(wanted);
    const parser = adapter.createParser(info, tools);
    readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, before.size, () => parser.gap());
    if (!sameFile(fs.statSync(info.file), before)) return null;
    for (const [n, digest] of wanted) {
      if (tools.kept.get(n)?.digest !== digest) return null;
    }
    return tools.kept;
  };

  const promptText = (turn, texts) => {
    const parts = turn.prompts.map(handle => texts.get(handle.n).text);
    return parts.length === 1 ? parts[0] : clip(parts.join('\n\n'));
  };

  // The cursor stands for the records it names. It holds only while each of them is still a
  // complete record of this harness and session carrying that turn.
  const cursorHolds = (cursor, before) => {
    if (!cursor || cursor.settled !== true || cursor.size !== before.size || cursor.mtime_ms !== before.mtimeMs) return false;
    if (!(cursor.since_ms === null || (sinceMs !== null && sinceMs >= cursor.since_ms))) return false;
    const records = cursor.records;
    if (!records || typeof records !== 'object' || Array.isArray(records)) return false;
    const entries = Object.entries(records);
    if (entries.length && !/^[a-f0-9]{12}$/.test(String(cursor.session))) return false;
    return entries.every(([relative, turnHash]) => {
      if (typeof turnHash !== 'string' || !RECORD_PATH.test(relative)) return false;
      if (!path.basename(relative).startsWith(`${harness}-${cursor.session}-`)) return false;
      const record = readTurnRecord(root, relative, strictPerms);
      return Boolean(record) && record.metadata.harness === harness && record.turnHash === turnHash &&
        record.metadata.status !== 'in_flight' && record.prompt !== null;
    });
  };

  const sweepFile = (info, stateDir) => {
    const before = fs.statSync(info.file);
    const cursorFile = stateDir
      ? path.join(stateDir, `${adapter.name}-${hash(`${adapter.name}\0${info.file}`).slice(0, 16)}.json`)
      : null;
    if (cursorFile && cursorHolds(readCursor(cursorFile, strictPerms), before)) {
      result.sessions.unchanged++;
      return;
    }

    const parser = adapter.createParser(info, createTextTools(null));
    const lineStats = readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, before.size, () => parser.gap());
    result.lines.malformed += lineStats.malformed;
    result.lines.oversized += lineStats.oversized;
    if (lineStats.partialTail) result.lines.partial_tail++;
    const parsed = parser.finish();
    // The whole id: two sessions whose ids only start alike are two sessions.
    const sessionId = String(parsed.sessionId || info.sessionId || '').trim();

    let settled = !lineStats.partialTail;
    const records = new Map();
    const subagent = Boolean(info.subagent || parsed.subagent) ||
      isWorkerOrSubagent({ is_subagent: Boolean(info.subagent || parsed.subagent), transcript_path: info.file }, env);
    if (subagent) {
      result.sessions.subagent++;
    } else if (!sameFile(fs.statSync(info.file), before)) {
      // Bytes arrived while the log was being read. Nothing read from it is published.
      result.sessions.changed++;
      settled = false;
    } else if (!sessionId) {
      result.sessions.failed++;
      settled = false;
    } else {
      result.sessions.swept++;
      // Date.now() is whole milliseconds and mtime is not, so a zero window must not compare.
      const quiet = (quietMs <= 0 || now - before.mtimeMs >= quietMs) && !lineStats.partialTail;
      const candidates = [];
      // Turns the log has no final reply for. A staged hook record of one of them stays owed.
      const unanswered = [];
      parsed.turns.forEach((turn, index) => {
        const turnId = turn.turnId === undefined || turn.turnId === null ? '' : String(turn.turnId).trim();
        const turnHash = turnId ? hash(turnId).slice(0, 16) : null;
        // A row of this turn was there and could not be read. What it said is not known, so the
        // turn is not judged at all: the hidden row is not treated as if it were absent.
        if (turn.indeterminate) return skip('unreadable_row');
        if (turn.rolledBack) return skip('rolled_back');
        // Only the last turn of a log can still be running.
        const last = index === parsed.turns.length - 1;
        const reply = turn.reply && !turn.reply.empty ? turn.reply : null;
        if (last && !quiet && !(turn.aborted && !reply)) {
          settled = false;
          return skip('incomplete');
        }
        // No positive evidence of a final answer: interrupted, aborted, or it never came.
        if (!reply) {
          if (turnHash) unanswered.push(turnHash);
          return skip('no_final_reply');
        }
        const eventAt = toIso(turn.eventAt);
        if (!eventAt) return skip('bad_timestamp');
        if (sinceMs !== null && Date.parse(eventAt) < sinceMs) return skip('before_since');
        const prompts = (turn.prompts || []).filter(handle => handle && !handle.empty);
        if (!prompts.length) return skip('injected_preamble');
        if (!turnHash) return skip('no_turn_id');
        if (reply.credential || prompts.some(handle => handle.credential)) return skip('possible_credential');
        const promptLen = prompts.reduce((sum, handle) => sum + handle.len, 2 * (prompts.length - 1));
        if (promptLen < 25 && reply.plain && prompts.every(handle => handle.plain)) return skip('trivial');
        candidates.push({
          turnHash,
          eventAt,
          prompts,
          reply,
          chars: prompts.concat(reply).reduce((sum, handle) => sum + Math.min(handle.len, MAX_CAPTURE_CHARS + TRUNCATED.length), 0),
        });
      });
      candidates.sort((a, b) => (a.eventAt < b.eventAt ? -1 : a.eventAt > b.eventAt ? 1 : 0));
      if (!writeTurns(info, before, sessionId, candidates, unanswered, records)) settled = false;
    }

    if (cursorFile && !dryRun) {
      publish(runtime, cursorFile, JSON.stringify({
        schema: 2,
        size: before.size,
        mtime_ms: before.mtimeMs,
        settled: settled && sameFile(fs.statSync(info.file), before),
        since_ms: sinceMs,
        session: sessionId ? hash(sessionId).slice(0, 12) : null,
        records: Object.fromEntries(records),
      }) + '\n', true);
    }
  };

  // Returns false when a turn of this log is still owed: the cursor must not settle past it.
  const writeTurns = (info, before, sessionId, candidates, unanswered, records) => {
    const sessionShort = hash(sessionId).slice(0, 12);
    let owed = false;
    const settle = (turn, verdict) => {
      if (verdict.rel) records.set(verdict.rel, turn.turnHash);
      skip(verdict.reason);
    };

    // First without locks, so a log whose turns are all present costs no second read.
    const seen = sessionIndex(sessionShort);
    // The hook staged a prompt and the log has no final reply for it yet. Neither writer can
    // finish that turn now, so the log is read again next time.
    if (unanswered.some(turnHash => {
      const entry = seen.turns.get(turnHash);
      return Boolean(entry) && Boolean(entry.inFlight) && !entry.first;
    })) owed = true;

    const work = [];
    for (const turn of candidates) {
      const verdict = classify(seen, turn);
      if (verdict.kind === 'skip') settle(turn, verdict);
      else work.push(turn);
    }

    const batches = [];
    let size = 0;
    for (const turn of work) {
      if (!batches.length || size + turn.chars > BATCH_CHARS || batches.at(-1).length >= BATCH_TURNS) {
        batches.push([]);
        size = 0;
      }
      batches.at(-1).push(turn);
      size += turn.chars;
    }

    for (const batch of batches) {
      const texts = readTexts(info, batch, before);
      if (!texts) {
        result.sessions.changed++;
        return false;
      }
      let stale = false;
      const commit = () => {
        const index = sessionIndex(sessionShort);
        let seq = index.maxSeq;
        for (let at = 0; at < batch.length; at++) {
          const turn = batch[at];
          const verdict = classify(index, turn);
          if (verdict.kind === 'skip') {
            settle(turn, verdict);
            continue;
          }
          // The log is checked again right before each write. If it moved since the text was
          // read, nothing more of it is published by this sweep.
          if (!sameFile(fs.statSync(info.file), before)) {
            for (let rest = at; rest < batch.length; rest++) skip('source_changed');
            stale = true;
            break;
          }
          const reply = texts.get(turn.reply.n).text;

          if (verdict.kind === 'complete') {
            // The hook staged this prompt and its Stop never came. The log holds the final
            // reply, so the record is finished the way the Stop would have finished it.
            const staged = readTurnRecord(root, verdict.rel, strictPerms);
            if (!staged || staged.metadata.status !== 'in_flight' || staged.prompt === null) {
              skip('invalid_record');
              continue;
            }
            const ledger = dryRun ? null : readCaptureLedgerSnapshot(root, strictPerms).entries.get(verdict.rel);
            if (ledger?.filtered) {
              skip('hook_in_flight');
              continue;
            }
            if (ledger?.sha256 && hash(staged.raw) !== ledger.sha256) {
              skip('conflict_modified');
              continue;
            }
            const sources = [...(staged.metadata.sources || [])];
            if (!sources.some(source => /^prompt-len:\d+$/.test(source))) sources.push(`prompt-len:${staged.prompt.length}`);
            sources.push(`sweep:${adapter.name}`, `reply:${turn.reply.clipDigest}`);
            if (sources.length > 16) {
              skip('invalid_record');
              continue;
            }
            const encoded = encode({
              schema: 1,
              id: staged.metadata.id,
              kind: 'session',
              status: 'complete',
              scope: 'sources',
              author: { id: synthId, role: 'assistant' },
              authority: 'assistant_report',
              source_channel: 'hook_turn',
              trust_tier: staged.metadata.trust_tier,
              harness,
              session_id: staged.metadata.session_id,
              recorded_at: staged.metadata.recorded_at,
              event_at: staged.metadata.event_at,
              title: buildTitle(harness, staged.prompt, reply),
              sources,
            }, `## User\n\n${staged.prompt}\n\n## Assistant (${synthId})\n\n${reply}`);
            const flaw = flawOf(encoded);
            if (flaw) {
              skip(flaw);
              continue;
            }
            if (!dryRun) {
              const target = confinedPath(root, verdict.rel, strictPerms);
              const conflict = withCaptureLedgerLock(root, strictPerms, () => {
                if (readTurnRecord(root, verdict.rel, strictPerms)?.raw !== staged.raw) return true;
                publish(runtime, target, encoded, true);
                writeLedgerLineLocked(root, {
                  path: verdict.rel,
                  id: staged.metadata.id,
                  status: 'complete',
                  sha256: hash(encoded),
                  filtered: false,
                });
                return false;
              });
              if (conflict) {
                skip('conflict_modified');
                continue;
              }
              records.set(verdict.rel, turn.turnHash);
            }
            remember(index, sessionShort, turn, staged.metadata.id, dryRun ? null : verdict.rel, 'hook_turn');
            result.turns[COUNT.complete]++;
            continue;
          }

          const prompt = promptText(turn, texts);
          const sources = [
            `capture:${harness}/${sessionShort}`,
            `turn:${turn.turnHash}`,
            `prompt-len:${prompt.length}`,
            `sweep:${adapter.name}`,
            `reply:${turn.reply.clipDigest}`,
          ];
          if (verdict.kind === 'revise') sources.push(`revision-of:${verdict.of}`);
          // Who started the conversation could not be worked out. Said so, never guessed.
          if (info.origin === 'unknown') sources.push('origin:unknown');
          const body = `## User\n\n${prompt}\n\n## Assistant (${synthId})\n\n${reply}`;
          const ym = monthDirFor(turn.eventAt);
          let target = null;
          let encoded = null;
          while (seq < MAX_SEQ) {
            seq++;
            const identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
            if (fs.lstatSync(path.join(root, identity.relative), { throwIfNoEntry: false })) continue;
            encoded = encode({
              schema: 1,
              id: identity.id,
              kind: 'session',
              status: 'complete',
              scope: 'sources',
              author: { id: synthId, role: 'assistant' },
              authority: 'assistant_report',
              source_channel: 'import',
              trust_tier: 'unattested_local',
              harness,
              session_id: sessionId.slice(0, 256).toWellFormed(),
              recorded_at: new Date().toISOString(),
              event_at: turn.eventAt,
              title: buildTitle(harness, prompt, reply),
              sources,
            }, body);
            target = identity;
            break;
          }
          if (!target) {
            skip('session_full');
            continue;
          }
          const flaw = flawOf(encoded);
          if (flaw) {
            seq--;
            skip(flaw);
            continue;
          }
          if (!dryRun) {
            ensureDir(root, `sources/events/${ym}`, strictPerms);
            if (!publish(runtime, confinedPath(root, target.relative, strictPerms), encoded, false)) {
              // Something else took this name first. Nothing was written: the next sweep retries.
              owed = true;
              skip('publish_collision');
              continue;
            }
            records.set(target.relative, turn.turnHash);
          }
          remember(index, sessionShort, turn, target.id, dryRun ? null : target.relative, 'import');
          result.turns[COUNT[verdict.kind]]++;
        }
        if (dryRun) dryFor(sessionShort).maxSeq = Math.max(dryFor(sessionShort).maxSeq, seq);
      };
      // The lock hook capture takes for this session. Both writers decide and write under it.
      if (dryRun) commit();
      else withSessionLock(lockFilePath(root, harness, sessionId), commit);
      if (stale) {
        result.sessions.changed++;
        return false;
      }
    }
    return !owed;
  };

  if (dryRun) {
    run(stateDirAt(root, SWEEP_STATE_DIR, strictPerms, false));
  } else {
    const stateDir = stateDirAt(root, SWEEP_STATE_DIR, strictPerms, true);
    // One sweep per harness at a time. A second one fails fast instead of queueing.
    withFileLock(path.join(stateDir, `${adapter.name}.lock`), () => run(stateDir), { label: 'session sweep', timeoutMs: 0 });
  }

  if (result.sessions.failed > 0) result.state = 'partial';
  return result;
}

module.exports = {
  ADAPTER_NAMES,
  DEFAULT_QUIET_MS,
  readJsonLines,
  stripInjected,
  sweepSessions,
};
