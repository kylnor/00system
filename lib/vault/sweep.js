'use strict';

// Session sweep: import conversation turns from the native session logs that agent CLIs already
// write to disk. Capture then no longer depends on a per-harness hook being installed and trusted.
//
// The sweep never writes to a source log, never opens a network connection, and writes records in
// the same shape and layout as hook capture, marked with `source_channel: "import"`.
//
// Identity lives on disk and is shared with hook capture (see turn-identity.js). A turn is already
// present when a complete record of the same session carries the same `turn:` hash, or when a
// record of another session carries it and its prompt text is the same. Matching text alone never
// suppresses a turn: two turns that say the same thing are two turns.
//
// A log is read in two passes so that memory does not grow with the log. The first pass keeps
// only a digest and a few flags for each message. The second pass picks up the text of the turns
// that will be written, a bounded batch at a time, and is checked against the first.
//
// The per-file cursor under `.00system/sweep-state/` only saves the work of parsing unchanged
// logs. It lists the records it stands for, and is ignored when one of them is gone.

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
} = require('./capture');
const {
  TURN_CLAIM_DIR, turnLockPath, readClaims, addClaim, claimsBackfilled, markClaimsBackfilled,
  scanTurnClaims, readTurnRecord,
} = require('./turn-identity');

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
const CLAIM_BACKFILL_CHUNK = 200;
const TRUNCATED = '\n\n[truncated]';
const RECORD_PATH = /^sources\/events\/\d{4}\/\d{2}\/[a-z0-9-]+\.md$/;

// Blocks a harness injects around or instead of what the person typed.
const INJECTED_TAGS = [
  'session_context', 'hook_context', 'environment_context', 'user_instructions', 'system-reminder',
  'ADDITIONAL_METADATA', 'USER_SETTINGS_CHANGE',
];
const INJECTED_BLOCK = new RegExp(`<(${INJECTED_TAGS.join('|')})>[\\s\\S]*?</\\1>`, 'g');
const INJECTED_OPEN = new RegExp(`^<(${INJECTED_TAGS.join('|')})>`);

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
function readJsonLines(file, onObject, shouldStop, limit = Infinity) {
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
        if (terminated) stats.malformed++;
        else stats.partialTail = true;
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
  const stripped = value.replace(INJECTED_BLOCK, '').trim();
  if (INJECTED_OPEN.test(stripped)) return '';
  return stripped;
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
    const digest = hash(text);
    const clipped = clip(text);
    if (wanted && wanted.has(n)) kept.set(n, { digest, text: clipped });
    return {
      n,
      empty: !text,
      credential: Boolean(text) && credential.test(text),
      digest,
      clipDigest: clipped === text ? digest : hash(clipped),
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

// What is already on disk for one session, by turn hash. A staged hook record (prompt only, still
// in flight) and a reply that was filed without its prompt are not complete turns.
function loadSessionIndex(root, harness, sessionShort, strictPerms) {
  const scan = scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms);
  const turns = new Map();
  for (const file of scan.files) {
    const record = readTurnRecord(root, file.rel, strictPerms);
    if (!record || !record.turnHash) continue;
    const inFlight = record.metadata.status === 'in_flight';
    if (!inFlight && record.prompt === null) continue;
    const entry = { channel: record.metadata.source_channel || 'hook_turn', complete: !inFlight, rel: file.rel };
    const prior = turns.get(record.turnHash);
    if (!prior || (!prior.complete && entry.complete)) turns.set(record.turnHash, entry);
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
    if (!parsed || parsed.schema !== 1 || typeof parsed.size !== 'number' || typeof parsed.mtime_ms !== 'number') return null;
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

  const result = {
    state: 'ok',
    harness: adapter.name,
    record_harness: harness,
    dry_run: dryRun,
    sessions: { seen: 0, swept: 0, unchanged: 0, subagent: 0, changed: 0, failed: 0 },
    turns: { [dryRun ? 'would_import' : 'imported']: 0, skipped: 0 },
    skipped: {},
    lines: { malformed: 0, oversized: 0, partial_tail: 0 },
  };
  const countKey = dryRun ? 'would_import' : 'imported';
  const skip = reason => {
    result.turns.skipped++;
    result.skipped[reason] = (result.skipped[reason] || 0) + 1;
  };

  // The worker screen capture applies to the environment applies here too.
  if (isWorkerOrSubagent({}, env)) {
    return { ...result, state: 'skipped', reason: 'worker_or_subagent' };
  }

  // Turn claims: where a record with a given turn hash lives, in any month and any session.
  // A real run reads the claim files, which the first sweep backfills. A dry run writes nothing,
  // so until that backfill exists it scans the vault once instead.
  let scannedClaims = null;
  let claimsOnDisk = null;
  const claimPaths = turnHash => {
    if (claimsOnDisk === null) claimsOnDisk = !dryRun || claimsBackfilled(root, harness, strictPerms);
    if (claimsOnDisk) return readClaims(root, harness, turnHash, strictPerms);
    if (!scannedClaims) scannedClaims = scanTurnClaims(root, harness, strictPerms);
    return scannedClaims.get(turnHash) || [];
  };
  // A dry run publishes nothing, so it remembers what it would have published: without that, a
  // turn present in two logs would be counted twice where a real run writes it once.
  const dryTurns = new Map();
  const turnLock = fn => withFileLock(turnLockPath(root, harness), fn, { label: 'capture turn identity', timeoutMs: 15_000 });

  const prepareClaims = () => {
    stateDirAt(root, TURN_CLAIM_DIR, strictPerms, true);
    if (claimsBackfilled(root, harness, strictPerms)) return;
    const pairs = [];
    for (const [turnHash, paths] of scanTurnClaims(root, harness, strictPerms)) {
      for (const relative of paths) pairs.push([turnHash, relative]);
    }
    for (let at = 0; at < pairs.length; at += CLAIM_BACKFILL_CHUNK) {
      turnLock(() => {
        for (const [turnHash, relative] of pairs.slice(at, at + CLAIM_BACKFILL_CHUNK)) {
          addClaim(root, harness, turnHash, relative, strictPerms);
        }
      });
    }
    markClaimsBackfilled(root, harness);
  };

  const run = stateDir => {
    for (const sourceDir of sourceDirs) {
      for (const info of adapter.discover(sourceDir)) {
        result.sessions.seen++;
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
    readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, before.size);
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

  const sweepFile = (info, stateDir) => {
    const before = fs.statSync(info.file);
    const cursorFile = stateDir
      ? path.join(stateDir, `${adapter.name}-${hash(`${adapter.name}\0${info.file}`).slice(0, 16)}.json`)
      : null;
    const cursor = cursorFile ? readCursor(cursorFile, strictPerms) : null;
    if (cursor && cursor.settled === true && cursor.size === before.size && cursor.mtime_ms === before.mtimeMs &&
        (cursor.since_ms === null || (sinceMs !== null && sinceMs >= cursor.since_ms)) &&
        // The cursor stands for these records. If one is gone the log is read again.
        Array.isArray(cursor.records) && cursor.records.every(relative =>
          typeof relative === 'string' && RECORD_PATH.test(relative) &&
          fs.lstatSync(path.join(root, relative), { throwIfNoEntry: false })?.isFile())) {
      result.sessions.unchanged++;
      return;
    }

    const parser = adapter.createParser(info, createTextTools(null));
    const lineStats = readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true, before.size);
    result.lines.malformed += lineStats.malformed;
    result.lines.oversized += lineStats.oversized;
    if (lineStats.partialTail) result.lines.partial_tail++;
    const parsed = parser.finish();
    const sessionId = String(parsed.sessionId || info.sessionId || '').trim().slice(0, 256);

    let settled = !lineStats.partialTail;
    const records = new Set();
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
      parsed.turns.forEach((turn, index) => {
        // Only the last turn of a log can still be running.
        const last = index === parsed.turns.length - 1;
        const reply = turn.reply && !turn.reply.empty ? turn.reply : null;
        if (last && !quiet && !(turn.aborted && !reply)) {
          settled = false;
          return skip('incomplete');
        }
        // No positive evidence of a final answer: interrupted, aborted, or it never came.
        if (!reply) return skip('no_final_reply');
        const eventAt = toIso(turn.eventAt);
        if (!eventAt) return skip('bad_timestamp');
        if (sinceMs !== null && Date.parse(eventAt) < sinceMs) return skip('before_since');
        const prompts = (turn.prompts || []).filter(handle => handle && !handle.empty);
        if (!prompts.length) return skip('injected_preamble');
        if (!turn.turnId) return skip('no_turn_id');
        if (reply.credential || prompts.some(handle => handle.credential)) return skip('possible_credential');
        const promptLen = prompts.reduce((sum, handle) => sum + handle.len, 2 * (prompts.length - 1));
        if (promptLen < 25 && reply.plain && prompts.every(handle => handle.plain)) return skip('trivial');
        candidates.push({
          turnHash: hash(String(turn.turnId).trim().slice(0, 256)).slice(0, 16),
          eventAt,
          prompts,
          reply,
          promptKey: hash(prompts.map(handle => handle.clipDigest).join(' ')),
          chars: prompts.concat(reply).reduce((sum, handle) => sum + Math.min(handle.len, MAX_CAPTURE_CHARS + TRUNCATED.length), 0),
        });
      });
      candidates.sort((a, b) => (a.eventAt < b.eventAt ? -1 : a.eventAt > b.eventAt ? 1 : 0));
      if (!writeTurns(info, before, sessionId, candidates, records)) settled = false;
    }

    if (cursorFile && !dryRun) {
      publish(runtime, cursorFile, JSON.stringify({
        schema: 1,
        size: before.size,
        mtime_ms: before.mtimeMs,
        settled: settled && sameFile(fs.statSync(info.file), before),
        since_ms: sinceMs,
        records: [...records],
      }) + '\n', true);
    }
  };

  // Returns false when a turn of this log is still owed: the cursor must not settle past it.
  const writeTurns = (info, before, sessionId, candidates, records) => {
    const sessionShort = hash(sessionId).slice(0, 12);
    let owed = false;

    // A turn some record already stands for. A staged hook record is not a finished turn: the
    // hook may still complete it, so the turn is neither imported nor settled.
    const known = (turn, entry) => {
      if (!entry) return false;
      if (!entry.complete) {
        owed = true;
        skip('hook_in_flight');
      } else {
        if (entry.rel) records.add(entry.rel);
        skip(entry.channel === 'import' ? 'already_imported' : 'already_captured');
      }
      return true;
    };
    const dryKey = turn => `${sessionId}\0${turn.turnHash}`;
    const sameSession = (index, turn) => index.turns.get(turn.turnHash) ||
      (dryRun && dryTurns.has(dryKey(turn)) ? { channel: 'import', complete: true, rel: null } : null);

    // First without locks, so a log whose turns are all present costs no second read.
    const seen = loadSessionIndex(root, harness, sessionShort, strictPerms);
    const fresh = [];
    const unclaimed = [];
    for (const turn of candidates) {
      const entry = sameSession(seen, turn);
      if (!known(turn, entry)) fresh.push(turn);
      else if (entry.complete && entry.rel && !claimPaths(turn.turnHash).includes(entry.rel)) unclaimed.push([turn.turnHash, entry.rel]);
    }
    if (unclaimed.length && !dryRun) {
      turnLock(() => unclaimed.forEach(([turnHash, relative]) => addClaim(root, harness, turnHash, relative, strictPerms)));
    }

    const batches = [];
    let size = 0;
    for (const turn of fresh) {
      if (!batches.length || size + turn.chars > BATCH_CHARS || batches.at(-1).length >= BATCH_TURNS) {
        batches.push([]);
        size = 0;
      }
      batches.at(-1).push(turn);
      size += turn.chars;
    }

    for (const batch of batches) {
      // A dry run needs text only to compare a prompt with a record that claims the same turn.
      const need = dryRun ? batch.filter(turn => claimPaths(turn.turnHash).length > 0) : batch;
      const texts = need.length ? readTexts(info, need, before) : new Map();
      if (!texts) {
        result.sessions.changed++;
        return false;
      }
      const commit = () => {
        const index = loadSessionIndex(root, harness, sessionShort, strictPerms);
        let seq = index.maxSeq;
        for (const turn of batch) {
          if (known(turn, sameSession(index, turn))) continue;

          // The same turn filed under another session id. The turn id can repeat between
          // sessions, so the prompt must be the same text too.
          let alias = null;
          const claimed = claimPaths(turn.turnHash);
          if (claimed.length) {
            const prompt = promptText(turn, texts);
            for (const relative of claimed) {
              const record = readTurnRecord(root, relative, strictPerms);
              if (!record || record.turnHash !== turn.turnHash || record.metadata.harness !== harness) continue;
              if (record.metadata.session_id === sessionId || record.prompt !== prompt) continue;
              const complete = record.metadata.status !== 'in_flight';
              if (complete && record.reply === null) continue;
              alias = { channel: record.metadata.source_channel || 'hook_turn', complete, rel: relative };
              if (complete) break;
            }
          }
          if (!alias && dryRun && (dryTurns.get(turn.turnHash) || []).some(other =>
            other.sessionId !== sessionId && other.promptKey === turn.promptKey)) {
            alias = { channel: 'import', complete: true, rel: null };
          }
          if (known(turn, alias)) continue;

          const ym = monthDirFor(turn.eventAt);
          if (dryRun) {
            if (seq >= MAX_SEQ) {
              skip('session_full');
              continue;
            }
            seq++;
            if (!dryTurns.has(turn.turnHash)) dryTurns.set(turn.turnHash, []);
            dryTurns.get(turn.turnHash).push({ sessionId, promptKey: turn.promptKey });
            dryTurns.set(dryKey(turn), true);
            result.turns[countKey]++;
            continue;
          }

          const prompt = promptText(turn, texts);
          const reply = texts.get(turn.reply.n).text;
          const sources = [
            `capture:${harness}/${sessionShort}`,
            `turn:${turn.turnHash}`,
            `prompt-len:${prompt.length}`,
            `sweep:${adapter.name}`,
          ];
          const body = `## User\n\n${prompt}\n\n## Assistant (${synthId})\n\n${reply}`;
          let target = null;
          let encoded = null;
          while (seq < MAX_SEQ) {
            seq++;
            const identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
            if (fs.lstatSync(path.join(root, identity.relative), { throwIfNoEntry: false })) continue;
            const metadata = {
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
              session_id: sessionId,
              recorded_at: new Date().toISOString(),
              event_at: turn.eventAt,
              title: buildTitle(harness, prompt, reply),
              sources,
            };
            encoded = encode(metadata, body);
            target = identity;
            break;
          }
          if (!target) {
            skip('session_full');
            continue;
          }
          if (Buffer.byteLength(encoded, 'utf8') > MAX_FILE) {
            seq--;
            skip('too_large');
            continue;
          }
          try {
            decode(encoded);
          } catch {
            seq--;
            skip('invalid_record');
            continue;
          }
          ensureDir(root, `sources/events/${ym}`, strictPerms);
          if (!publish(runtime, confinedPath(root, target.relative, strictPerms), encoded, false)) {
            // Something else took this name first. Nothing was written: the next sweep retries.
            owed = true;
            skip('publish_collision');
            continue;
          }
          addClaim(root, harness, turn.turnHash, target.relative, strictPerms);
          records.add(target.relative);
          index.turns.set(turn.turnHash, { channel: 'import', complete: true, rel: target.relative });
          result.turns[countKey]++;
        }
      };
      // Same order as hook capture: the session lock, then the harness turn lock.
      if (dryRun) commit();
      else withSessionLock(lockFilePath(root, harness, sessionId), () => turnLock(commit));
    }
    return !owed;
  };

  if (dryRun) {
    run(stateDirAt(root, SWEEP_STATE_DIR, strictPerms, false));
  } else {
    const stateDir = stateDirAt(root, SWEEP_STATE_DIR, strictPerms, true);
    // One sweep per harness at a time. A second one fails fast instead of queueing.
    withFileLock(path.join(stateDir, `${adapter.name}.lock`), () => {
      prepareClaims();
      run(stateDir);
    }, { label: 'session sweep', timeoutMs: 0 });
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
