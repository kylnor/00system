'use strict';

// Session sweep: import conversation turns from the native session logs that agent CLIs already
// write to disk. Capture then no longer depends on a per-harness hook being installed and trusted.
//
// The sweep never writes to a source log and never opens a network connection. It only ever
// creates new records, in the same shape and layout as hook capture, marked with
// `source_channel: "import"`. It never modifies, completes, renames or rewrites a record that
// already exists, whoever wrote it.
//
// A turn is one harness, one session and one turn id, all three in full (see turn-identity.js).
// The sweep looks for a turn only among the records of its own session. Nothing is matched across
// sessions and nothing is matched by text.
//
// What the sweep does with a turn that has a final reply in the log:
//   a complete hook record of the turn   skip it: the hook captured the turn
//   an import with the same reply        skip it
//   an import with another reply         write a new record marked `revision-of:` the first
//   anything else                        import it as a new record
// "Anything else" includes a hook record that is still in flight, a hook record that holds only a
// reply, and a record that no longer decodes. The result can be a duplicate. It is never a lost
// or altered reply.
//
// Every run reads every log in scope again and decides turn by turn from the records on disk.
// There is no cursor. A log is read in two passes so that memory does not grow with its text: the
// first keeps only a digest and a few flags for each message, the second picks up the text of the
// turns that will be written, a bounded batch at a time, and is checked against the first.

const { createHash } = require('node:crypto');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { VaultError, MAX_CAPTURE_CHARS, hash, encode, decode, credential, slug, reference } = require('./schema');
const { MAX_FILE, IS_POSIX, ensureDir, owned, inspect, publish, confinedPath, openRoot, syncDir } = require('./files');
const { policyAt } = require('./review');
const { monthDirFor } = require('./store');
const { withFileLock, normalizeHarnessName, isWorkerOrSubagent, isTrivialPair } = require('./capture');
const { readTurnRecord, buildTitle, turnFileFor, sessionLockPath, sessionFiles } = require('./turn-identity');

// One adapter per harness. Adding a harness means adding a file here; the core does not change.
const ADAPTERS = {
  gemini: require('./sweep/gemini'),
  codex: require('./sweep/codex'),
  antigravity: require('./sweep/antigravity'),
};
const ADAPTER_NAMES = Object.keys(ADAPTERS);

const SWEEP_STATE_DIR = '.00system/sweep-state';
const READ_CHUNK = 1024 * 1024;
const MAX_LINE_BYTES = 16 * 1024 * 1024;
const MAX_SEQ = 9999;
// A log touched this recently may still be mid-turn: leave its last turn for the next sweep.
const DEFAULT_QUIET_MS = 60_000;
// Stale stage-*.tmp files left by an interrupted publish (e.g. SIGKILL) are cleaned after 15 minutes.
const STALE_STAGE_MS = 15 * 60 * 1000;
const STAGE_FILE = /^stage-[0-9a-f-]+\.tmp$/;
// Text held in memory at once while writing records.
const BATCH_CHARS = 4 * 1024 * 1024;
// Turns written under one hold of the session lock, so a hook never waits long behind a sweep.
const BATCH_TURNS = 50;
const TRUNCATED = '\n\n[truncated]';
// How much of each end of a prompt part is kept to screen the seam between two parts.
const EDGE_CHARS = 256;
const SEAM_CHARS = 512;

// Blocks a harness injects around or instead of what the person typed.
const INJECTED_TAGS = [
  'session_context', 'hook_context', 'environment_context', 'user_instructions', 'system-reminder',
  'ADDITIONAL_METADATA', 'USER_SETTINGS_CHANGE',
];
const TAGS = INJECTED_TAGS.join('|');
// A block that holds no other injected block: removing these first unwinds nesting from the inside.
// A tag is known in any letter case, with attributes or space before its closing bracket.
const OPENER = `<(?:${TAGS})(?:\\s[^<>]*)?>`;
const INJECTED_INNERMOST = new RegExp(`<(${TAGS})(?:\\s[^<>]*)?>(?:(?!${OPENER})[\\s\\S])*?</\\1\\s*>`, 'gi');
const INJECTED_OPEN = new RegExp(OPENER, 'i');
const INJECTED_CLOSE = new RegExp(`</(?:${TAGS})\\s*>`, 'gi');
const INJECTED_EITHER = new RegExp(`${OPENER}|</(?:${TAGS})\\s*>`, 'i');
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
// The typed part of a prompt, '' when the whole message was injected by the harness, and what
// was found on the way: `opened` when an opener was left with nothing to close it, so whatever
// follows this text is injected too, and `closed` when a closer was left with nothing before it
// to open it, so whatever came before this text was.
// The text with every properly nested injected block taken out, innermost first, until none is
// left, or null when it will not come to rest. A space is left where a block was, so the text on
// either side of it can never join into a tag that was not there to begin with.
function withoutPairs(value) {
  let text = value;
  if (!text.includes('<')) return text;
  let passes = 0;
  for (;;) {
    const next = text.replace(INJECTED_INNERMOST, ' ');
    if (next === text) return text;
    text = next;
    if (++passes >= STRIP_PASSES) return null;
  }
}
// Whether an injected opener or closer is anywhere in the text.
function torn(value) {
  return typeof value === 'string' && INJECTED_EITHER.test(value);
}
function stripParts(value) {
  if (typeof value !== 'string') return { text: '', opened: false, closed: false };
  let text = value;
  let opened = false;
  let closed = false;
  if (text.includes('<')) {
    // Only properly nested pairs are removed. Text that will not come to rest is treated as
    // injected.
    text = withoutPairs(text);
    if (text === null) return { text: '', opened: true, closed: true };
    // What is left is unbalanced or mis-nested, and where its injected text starts and ends is
    // not known. It loses text rather than keep any: everything from the first opener to the end
    // goes, and so does everything up to and including the last closer before it.
    const open = INJECTED_OPEN.exec(text);
    if (open) {
      opened = true;
      text = text.slice(0, open.index);
    }
    let end = 0;
    for (const close of text.matchAll(INJECTED_CLOSE)) end = close.index + close[0].length;
    if (end) closed = true;
    text = text.slice(end);
  }
  return { text: text.trim(), opened, closed };
}
function stripInjected(value) {
  return stripParts(value).text;
}
// The text as it will be stored, before anything is screened out of it.
function cleaned(raw) {
  return (typeof raw === 'string' ? raw : '').replace(/\0/g, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').toWellFormed();
}
// The parts of one prompt that stand once they are read as the one text they are. A part is
// screened on its own, and that is the same as screening the joined text only while every part
// is whole. Once any part of several is left with an opener or a closer of its own, where the
// injected text runs across the parts is not known, and none of them stands.
// The same goes for a tag that only the join puts together: one part ends inside a tag and a
// later one finishes it.
function typedParts(handles) {
  const parts = (handles || []).filter(Boolean);
  if (parts.length > 1 && (parts.some(handle => handle.opened || handle.closed) || splitTag(parts))) return [];
  return parts.filter(handle => !handle.empty);
}
// The ends of one part that could be half of a tag: `tail` from a last `<` that nothing closes,
// `head` up to a first `>` that nothing opened, `bare` the whole of a short part with neither,
// which can only be the middle of one. Strings of their own, so the full text is not kept alive.
function seamOf(text) {
  const own = value => Buffer.from(value, 'utf8').toString('utf8');
  const lastOpen = text.lastIndexOf('<');
  const lastClose = text.lastIndexOf('>');
  const firstOpen = text.indexOf('<');
  const firstClose = text.indexOf('>');
  return {
    tail: lastOpen > lastClose ? own(text.slice(lastOpen, lastOpen + SEAM_CHARS)) : null,
    head: firstClose >= 0 && (firstOpen < 0 || firstOpen > firstClose) ? own(text.slice(Math.max(0, firstClose + 1 - SEAM_CHARS), firstClose + 1)) : null,
    bare: lastOpen < 0 && lastClose < 0 && text.length <= SEAM_CHARS ? own(text) : null,
  };
}
// Whether the parts, read one after another, put an injected tag together across a seam. Read
// both ways: with nothing between the parts, and with the blank line they are stored with.
function splitTag(parts) {
  let carry = null;
  for (const part of parts) {
    if (carry && typeof part.head === 'string' && (torn(carry[0] + part.head) || torn(`${carry[1]}\n\n${part.head}`))) return true;
    if (carry && typeof part.bare === 'string' && carry[1].length <= 4 * SEAM_CHARS) {
      carry = [carry[0] + part.bare, `${carry[1]}\n\n${part.bare}`];
      continue;
    }
    carry = typeof part.tail === 'string' ? [part.tail, part.tail] : null;
  }
  return false;
}

// The first 32 hex characters of the sha256, as a string of its own. A slice of the full hex
// string would keep the whole of it alive, and one of these is held for every message of a log.
function digest32(text) {
  return createHash('sha256').update(text).digest().toString('hex', 0, 16);
}

function clip(text) {
  return text.length > MAX_CAPTURE_CHARS ? (text.slice(0, MAX_CAPTURE_CHARS) + TRUNCATED).toWellFormed() : text;
}
// Both ends of a prompt part with its whitespace runs collapsed, as a string of its own. The
// credential patterns only ever cross whitespace of any length, so the ends are enough to screen
// the seam between two parts exactly as the full joined text would be screened.
function edgesOf(text) {
  const flat = text.replace(/\s+/g, ' ');
  const kept = flat.length <= 2 * EDGE_CHARS ? flat : `${flat.slice(0, EDGE_CHARS)}\n\0\n${flat.slice(-EDGE_CHARS)}`;
  return Buffer.from(kept, 'utf8').toString('utf8');
}

// What an adapter gets in place of message text. `prompt` and `reply` take the raw text of one
// message and hand back a small handle. Everything the sweep decides from the text (empty,
// possible credential, trivial, whether a reply changed) is decided here on the full text, before
// any truncation. The text itself is kept only for the ordinals named in `wanted`, already clipped
// to the capture limit.
function createTextTools(wanted) {
  let ordinal = 0;
  const kept = new Map();
  const make = (raw, typed) => {
    const n = ordinal++;
    // Cleaned first and screened after: nothing is taken out of the text once the injected
    // blocks are gone, so no tag can come together behind the screen.
    let text = cleaned(raw);
    const seam = typed ? seamOf(text) : null;
    const parts = typed ? stripParts(text) : null;
    text = (parts ? parts.text : text).trim();
    const digest = digest32(text);
    if (wanted && wanted.has(n)) kept.set(n, { digest, text: clip(text) });
    return {
      n,
      empty: !text,
      opened: Boolean(parts && parts.opened),
      closed: Boolean(parts && parts.closed),
      head: seam ? seam.head : null,
      tail: seam ? seam.tail : null,
      bare: seam ? seam.bare : null,
      credential: Boolean(text) && credential.test(text),
      // Of the full text, never of the clipped text.
      digest,
      len: text.length,
      edges: typed && text ? edgesOf(text) : '',
      // Short and free of anything that reads like a decision, a path or a link.
      plain: isTrivialPair('', text),
    };
  };
  return {
    prompt: raw => make(raw, true),
    reply: raw => make(raw, false),
    // For an adapter that has to find the typed part inside a wrapper of its own.
    pairs: raw => withoutPairs(cleaned(raw)),
    torn,
    typedParts,
    kept,
  };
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
//   hook      a complete record of the turn, prompt and reply, that the sweep did not write
//   imports   the replies the sweep has imported for the turn, by digest of the full reply
//   first     the id of the first import of the turn
// An import is known by its frontmatter alone: one a person edited or emptied still stands for
// its turn. A record that no longer decodes stands for nothing.
function loadSessionIndex(root, harness, sessionShort, strictPerms) {
  const scan = sessionFiles(root, harness, sessionShort, strictPerms);
  const turns = new Map();
  for (const file of scan.files) {
    const record = readTurnRecord(root, file.rel, strictPerms);
    if (!record || !record.turnHash || record.metadata.harness !== harness) continue;
    let entry = turns.get(record.turnHash);
    if (!entry) turns.set(record.turnHash, entry = { hook: false, imports: new Set(), first: null });
    if (record.metadata.source_channel === 'import') {
      const tagged = (record.metadata.sources || []).map(source => REPLY_SOURCE.exec(source)).find(Boolean);
      entry.imports.add(tagged ? tagged[1] : hash(record.reply || '').slice(0, 32));
      if (!entry.first) entry.first = record.metadata.id;
    } else if (record.metadata.status === 'complete' && record.prompt !== null && record.reply !== null) {
      entry.hook = true;
    }
  }
  return { maxSeq: scan.maxSeq, turns };
}

function stateDirAt(root, relative, strictPerms) {
  const dir = path.join(root, relative);
  if (inspect(dir, 'dir')) {
    owned(dir, 'dir', strictPerms);
    return dir;
  }
  fs.mkdirSync(dir, IS_POSIX ? { mode: 0o700 } : undefined);
  syncDir(path.dirname(dir));
  return dir;
}

function cleanStaleStageFiles(runtime, now) {
  let names;
  try {
    names = fs.readdirSync(runtime);
  } catch {
    return 0;
  }
  let cleaned = 0;
  for (const name of names) {
    if (!STAGE_FILE.test(name)) continue;
    const full = path.join(runtime, name);
    try {
      const st = fs.lstatSync(full);
      if (!st.isFile()) continue;
      if (now - st.mtimeMs < STALE_STAGE_MS) continue;
      fs.rmSync(full, { force: true });
      cleaned++;
    } catch {
      // A concurrent publish may have finished or removed the staging file.
    }
  }
  return cleaned;
}

// Windows file ids need 64 bits. As ordinary numbers they are rounded, and two files can look like one.
const statExact = file => fs.statSync(file, { bigint: true });

function sameFile(a, b) {
  return a.size === b.size &&
    a.mtimeNs === b.mtimeNs &&
    a.ino === b.ino &&
    a.dev === b.dev &&
    a.ctimeNs === b.ctimeNs;
}

function stringsOf(value, out = []) {
  if (typeof value === 'string') out.push(value);
  else if (value && typeof value === 'object') for (const child of Object.values(value)) stringsOf(child, out);
  return out;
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

  // What a turn was counted as: a new import, or a revision of an import.
  const COUNT = dryRun
    ? { import: 'would_import', revise: 'would_revise' }
    : { import: 'imported', revise: 'revised' };
  const result = {
    state: 'ok',
    harness: adapter.name,
    record_harness: harness,
    dry_run: dryRun,
    sessions: { seen: 0, swept: 0, subagent: 0, changed: 0, failed: 0 },
    turns: { [COUNT.import]: 0, [COUNT.revise]: 0, skipped: 0 },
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
  const blank = () => ({ hook: false, imports: new Set(), first: null });
  const sessionIndex = sessionShort => {
    const index = loadSessionIndex(root, harness, sessionShort, strictPerms);
    const pretend = dryRun ? dry.get(sessionShort) : null;
    if (pretend) {
      index.maxSeq = Math.max(index.maxSeq, pretend.maxSeq);
      for (const [turnHash, seen] of pretend.turns) {
        let entry = index.turns.get(turnHash);
        if (!entry) index.turns.set(turnHash, entry = blank());
        if (!entry.first) entry.first = seen.first;
        for (const digest of seen.imports) entry.imports.add(digest);
      }
    }
    return index;
  };
  const remember = (index, sessionShort, turn, id, seq) => {
    const stores = [index];
    if (dryRun) {
      if (!dry.has(sessionShort)) dry.set(sessionShort, { maxSeq: 0, turns: new Map() });
      const pretend = dry.get(sessionShort);
      pretend.maxSeq = Math.max(pretend.maxSeq, seq);
      stores.push(pretend);
    }
    for (const store of stores) {
      let entry = store.turns.get(turn.turnHash);
      if (!entry) store.turns.set(turn.turnHash, entry = blank());
      if (!entry.first) entry.first = id;
      entry.imports.add(turn.reply.digest);
    }
  };

  // What to do with a turn of the log, given the records of its own session.
  const classify = (index, turn) => {
    const entry = index.turns.get(turn.turnHash);
    if (!entry) return { kind: 'import' };
    if (entry.hook) return { kind: 'skip', reason: 'already_captured' };
    if (entry.imports.has(turn.reply.digest)) return { kind: 'skip', reason: 'already_imported' };
    // The log now ends this turn with a different reply. Loss is worse than a duplicate.
    if (entry.first) return { kind: 'revise', of: entry.first };
    return { kind: 'import' };
  };

  // A record is screened as it will sit on disk, and again value by value as it decodes: the
  // encoded text escapes whitespace that a pattern needs to see. A dry run applies the same
  // checks and gives the same reasons.
  const flawOf = encoded => {
    if (Buffer.byteLength(encoded, 'utf8') > MAX_FILE) return 'too_large';
    let doc;
    try {
      doc = decode(encoded);
    } catch {
      return 'invalid_record';
    }
    const values = stringsOf(doc.metadata, [encoded, doc.lines.slice(doc.bodyAt + 1).join('\n')]);
    return values.some(value => credential.test(value)) ? 'possible_credential' : null;
  };

  // Every log is read and judged before anything is written. In between, an adapter may look
  // again at whatever told it who started each session, and withdraw an answer that did not hold.
  const run = () => {
    if (!dryRun) cleanStaleStageFiles(runtime, now);
    const guarded = (step, ...args) => {
      try {
        return step(...args);
      } catch (error) {
        // Vault safety errors stop the sweep. A bad source file only costs that file.
        if (error instanceof VaultError) throw error;
        result.sessions.failed++;
        return null;
      }
    };
    const found = sourceDirs.flatMap(sourceDir => adapter.discover(sourceDir));
    const writes = [];
    for (const info of found) {
      result.sessions.seen++;
      const write = guarded(sweepFile, info);
      if (write) writes.push(write);
    }
    if (adapter.confirm) adapter.confirm(found);
    for (const info of found) {
      if (!info.origin) continue;
      if (!result.origins) result.origins = {};
      result.origins[info.origin] = (result.origins[info.origin] || 0) + 1;
    }
    for (const write of writes) guarded(write);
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
    readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, Number(before.size), () => parser.gap());
    if (!sameFile(statExact(info.file), before)) return null;
    for (const [n, digest] of wanted) {
      if (tools.kept.get(n)?.digest !== digest) return null;
    }
    return tools.kept;
  };

  const promptText = (turn, texts) => {
    const parts = turn.prompts.map(handle => texts.get(handle.n).text);
    return parts.length === 1 ? parts[0] : clip(parts.join('\n\n'));
  };

  const sweepFile = info => {
    const before = statExact(info.file);
    const parser = adapter.createParser(info, createTextTools(null));
    const lineStats = readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, Number(before.size), () => parser.gap());
    result.lines.malformed += lineStats.malformed;
    result.lines.oversized += lineStats.oversized;
    if (lineStats.partialTail) result.lines.partial_tail++;
    const parsed = parser.finish();
    // The whole id: two sessions whose ids only start alike are two sessions.
    const sessionId = String(parsed.sessionId || info.sessionId || '').trim();

    const subagent = Boolean(info.subagent || parsed.subagent) ||
      isWorkerOrSubagent({ is_subagent: Boolean(info.subagent || parsed.subagent), transcript_path: info.file }, env);
    if (subagent) {
      result.sessions.subagent++;
      return;
    }
    if (!sameFile(statExact(info.file), before)) {
      // Bytes arrived while the log was being read. Nothing read from it is published.
      result.sessions.changed++;
      return;
    }
    if (!sessionId) {
      result.sessions.failed++;
      return;
    }
    result.sessions.swept++;
    // The id is written into every record of the session, so it is screened whole, before it is cut.
    const idFlagged = credential.test(sessionId);
    // Date.now() is whole milliseconds and mtime is not, so a zero window must not compare.
    const quiet = (quietMs <= 0 || now - Number(before.mtimeMs) >= quietMs) && !lineStats.partialTail;
    const candidates = [];
    parsed.turns.forEach((turn, index) => {
      const turnId = turn.turnId === undefined || turn.turnId === null ? '' : String(turn.turnId).trim();
      // A row of this turn was there and could not be read. What it said is not known, so the
      // turn is not judged at all: the hidden row is not treated as if it were absent.
      if (turn.indeterminate) return skip('unreadable_row');
      if (turn.rolledBack) return skip('rolled_back');
      // Only the last turn of a log can still be running.
      const last = index === parsed.turns.length - 1;
      const reply = turn.reply && !turn.reply.empty ? turn.reply : null;
      if (last && !quiet && !(turn.aborted && !reply)) return skip('incomplete');
      // No positive evidence of a final answer: interrupted, aborted, or it never came.
      if (!reply) return skip('no_final_reply');
      const eventAt = toIso(turn.eventAt);
      if (!eventAt) return skip('bad_timestamp');
      if (sinceMs !== null && Date.parse(eventAt) < sinceMs) return skip('before_since');
      const prompts = typedParts(turn.prompts);
      if (!prompts.length) return skip('injected_preamble');
      if (!turnId) return skip('no_turn_id');
      if (idFlagged || reply.credential || prompts.some(handle => handle.credential)) return skip('possible_credential');
      // The whole prompt as it will be joined, before anything is cut: a label at the end of one
      // part and its value at the start of the next are one credential.
      if (prompts.length > 1 && credential.test(prompts.map(handle => handle.edges).join('\n\n'))) return skip('possible_credential');
      const promptLen = prompts.reduce((sum, handle) => sum + handle.len, 2 * (prompts.length - 1));
      if (promptLen < 25 && reply.plain && prompts.every(handle => handle.plain)) return skip('trivial');
      candidates.push({
        turnHash: hash(turnId).slice(0, 16),
        eventAt,
        prompts,
        reply,
        chars: prompts.concat(reply).reduce((sum, handle) => sum + Math.min(handle.len, MAX_CAPTURE_CHARS + TRUNCATED.length), 0),
      });
    });
    candidates.sort((a, b) => (a.eventAt < b.eventAt ? -1 : a.eventAt > b.eventAt ? 1 : 0));
    return () => writeTurns(info, before, sessionId, candidates);
  };

  const writeTurns = (info, before, sessionId, candidates) => {
    const sessionShort = hash(sessionId).slice(0, 12);

    // First without the lock, so a log whose turns are all present costs no second read.
    const seen = sessionIndex(sessionShort);
    const work = [];
    for (const turn of candidates) {
      const verdict = classify(seen, turn);
      if (verdict.kind === 'skip') skip(verdict.reason);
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
        return;
      }
      const commit = () => {
        const index = sessionIndex(sessionShort);
        let seq = index.maxSeq;
        for (const turn of batch) {
          const verdict = classify(index, turn);
          if (verdict.kind === 'skip') {
            skip(verdict.reason);
            continue;
          }
          const reply = texts.get(turn.reply.n).text;
          const prompt = promptText(turn, texts);
          const sources = [
            `capture:${harness}/${sessionShort}`,
            `turn:${turn.turnHash}`,
            `prompt-len:${prompt.length}`,
            `sweep:${adapter.name}`,
            `reply:${turn.reply.digest}`,
          ];
          if (verdict.kind === 'revise') sources.push(`revision-of:${verdict.of}`);
          // Who started the conversation could not be worked out. Said so, never guessed.
          if (info.origin === 'unknown') sources.push('origin:unknown');
          if (typeof info.threadId === 'string') {
            const threadRef = `t3-thread-id:${info.threadId}`;
            if (reference.safeParse(threadRef).success && !credential.test(threadRef) && !credential.test(JSON.stringify([threadRef]))) {
              sources.push(threadRef);
            }
          }
          const body = `## User\n\n${prompt}\n\n## Assistant (${synthId})\n\n${reply}`;
          const ym = monthDirFor(turn.eventAt);
          let target = null;
          let encoded = null;
          while (seq < MAX_SEQ) {
            seq++;
            const identity = turnFileFor(harness, sessionShort, seq, ym);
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
            // Never over a file that is there. Nothing was written: the next sweep imports it.
            if (!publish(runtime, confinedPath(root, target.relative, strictPerms), encoded, false)) {
              skip('publish_collision');
              continue;
            }
          }
          remember(index, sessionShort, turn, target.id, seq);
          result.turns[COUNT[verdict.kind]]++;
        }
      };
      // The lock hook capture takes for this session, so the two never pick the same file name.
      if (dryRun) commit();
      else withFileLock(sessionLockPath(root, harness, sessionId), commit, { label: 'capture session state', timeoutMs: 15_000 });
    }
  };

  if (dryRun) {
    run();
  } else {
    // One sweep per harness at a time. A second one fails fast instead of queueing.
    const stateDir = stateDirAt(root, SWEEP_STATE_DIR, strictPerms);
    withFileLock(path.join(stateDir, `${adapter.name}.lock`), run, { label: 'session sweep', timeoutMs: 0 });
  }

  if (result.sessions.failed > 0) result.state = 'partial';
  return result;
}

module.exports = {
  ADAPTER_NAMES,
  DEFAULT_QUIET_MS,
  readJsonLines,
  sameFile,
  statExact,
  stripInjected,
  sweepSessions,
};
