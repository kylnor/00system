'use strict';

// Session sweep: import conversation turns from the native session logs that agent CLIs already
// write to disk. Capture then no longer depends on a per-harness hook being installed and trusted.
//
// The sweep never writes to a source log, never opens a network connection, and writes records in
// the same shape and layout as hook capture, marked with `source_channel: "import"`.
//
// Identity lives on disk. A turn is already present when a record of the same session carries the
// same `turn:` hash, so a hook-captured turn is never written twice. The per-file cursor under
// `.00system/sweep-state/` only saves the work of parsing unchanged logs; losing it cannot
// create duplicates.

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

// One adapter per harness. Adding a harness means adding a file here; the core does not change.
const ADAPTERS = {
  gemini: require('./sweep/gemini'),
  codex: require('./sweep/codex'),
  antigravity: require('./sweep/antigravity'),
};
const ADAPTER_NAMES = Object.keys(ADAPTERS);

const SWEEP_STATE_DIR = '.00system/sweep-state';
const STATE_MAX_BYTES = 65_536;
const READ_CHUNK = 1024 * 1024;
const MAX_LINE_BYTES = 16 * 1024 * 1024;
const MAX_SEQ = 9999;
// A log touched this recently may still be mid-turn: leave its last turn for the next sweep.
const DEFAULT_QUIET_MS = 60_000;
// A last turn that never reached a final reply stops being "still running" after this long.
const DEFAULT_STALE_MS = 24 * 60 * 60 * 1000;
// Window for matching a hook-captured turn that was filed under a different session id.
const CROSS_SESSION_WINDOW_MS = 15 * 60 * 1000;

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
// A line that is not valid JSON is counted and skipped. An unterminated final line that does not
// parse is reported as a partial tail: the writer is probably mid-append.
function readJsonLines(file, onObject, shouldStop) {
  const stats = { malformed: 0, oversized: 0, partialTail: false, stopped: false };
  const fd = fs.openSync(file, fs.constants.O_RDONLY);
  try {
    const chunk = Buffer.allocUnsafe(READ_CHUNK);
    let pending = [];
    let pendingBytes = 0;
    let dropping = false;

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

    while (true) {
      const read = fs.readSync(fd, chunk, 0, READ_CHUNK, null);
      if (read === 0) break;
      let start = 0;
      while (start < read) {
        const newline = chunk.indexOf(0x0a, start);
        const end = newline === -1 || newline >= read ? read : newline;
        const piece = chunk.subarray(start, end);
        if (end === read && (newline === -1 || newline >= read)) {
          // No newline in the rest of this chunk: carry it over.
          if (!dropping) {
            pendingBytes += piece.length;
            if (pendingBytes > MAX_LINE_BYTES) {
              dropping = true;
              pending = [];
            } else {
              pending.push(Buffer.from(piece));
            }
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
        start = end + 1;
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

function normalizeText(value) {
  let text = typeof value === 'string' ? value : '';
  if (!text) return '';
  text = text.replace(/\0/g, '').replace(/\r\n/g, '\n').replace(/\r/g, '\n').trim();
  if (text.length > MAX_CAPTURE_CHARS) text = text.slice(0, MAX_CAPTURE_CHARS) + '\n\n[truncated]';
  return text.toWellFormed();
}

// Returns the typed part of a prompt, or '' when the whole message was injected by the harness.
function stripInjected(value) {
  if (typeof value !== 'string') return '';
  const stripped = value.replace(INJECTED_BLOCK, '').trim();
  if (INJECTED_OPEN.test(stripped)) return '';
  return stripped;
}

function toIso(value) {
  if (typeof value !== 'string' && typeof value !== 'number') return null;
  const ms = typeof value === 'number' ? value : Date.parse(value);
  if (!Number.isFinite(ms)) return null;
  const date = new Date(ms);
  const year = date.getUTCFullYear();
  if (year < 2000 || year > 9999) return null;
  return date.toISOString();
}

function promptOfRecord(doc) {
  const body = doc.lines.slice(doc.bodyAt + 1, -1).join('\n');
  const prefix = '## User\n\n';
  if (!body.startsWith(prefix)) return null;
  const rest = body.slice(prefix.length);
  const lenSrc = (doc.metadata.sources || []).find(s => /^prompt-len:\d+$/.test(s));
  if (lenSrc) {
    const len = Number(lenSrc.slice('prompt-len:'.length));
    if (len <= rest.length) return rest.slice(0, len);
  }
  const cut = rest.indexOf('\n\n## Assistant (');
  return cut >= 0 ? rest.slice(0, cut) : rest;
}

function readRecord(root, rel, strictPerms) {
  try {
    return decode(readFile(confinedPath(root, rel, strictPerms), MAX_FILE, strictPerms));
  } catch {
    return null;
  }
}

// What is already on disk for one session: turn hashes of every record, plus the prompts of
// hook records, so a hook turn whose id differs from the log's id still matches once.
function loadSessionIndex(root, harness, sessionShort, strictPerms) {
  const scan = scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms);
  const turns = new Map();
  const hookPrompts = new Map();
  for (const file of scan.files) {
    const doc = readRecord(root, file.rel, strictPerms);
    if (!doc) continue;
    const channel = doc.metadata.source_channel || 'hook_turn';
    const turnSrc = (doc.metadata.sources || []).find(s => /^turn:[a-f0-9]{16}$/.test(s));
    if (turnSrc) turns.set(turnSrc.slice(5), channel);
    if (channel === 'hook_turn') {
      const prompt = promptOfRecord(doc);
      if (prompt) {
        const key = hash(prompt);
        hookPrompts.set(key, (hookPrompts.get(key) || 0) + 1);
      }
    }
  }
  return { maxSeq: scan.maxSeq, turns, hookPrompts };
}

// Hook turns of the same harness filed in one month under any session, keyed by prompt hash.
// Covers a hook that names the session differently from the log (a thread id, for example).
function loadMonthHookIndex(root, harness, ym, strictPerms) {
  const index = new Map();
  const dir = path.join(root, 'sources/events', ym);
  if (!inspect(dir, 'dir')) return index;
  const prefix = `${harness}-`;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isFile() || !entry.name.startsWith(prefix) || !entry.name.endsWith('.md')) continue;
    const doc = readRecord(root, `sources/events/${ym}/${entry.name}`, strictPerms);
    if (!doc || doc.metadata.source_channel !== 'hook_turn' || doc.metadata.harness !== harness) continue;
    const prompt = promptOfRecord(doc);
    const at = Date.parse(doc.metadata.event_at || doc.metadata.recorded_at);
    if (!prompt || !Number.isFinite(at)) continue;
    const key = hash(prompt);
    if (!index.has(key)) index.set(key, []);
    index.get(key).push({ at, session: doc.metadata.session_id || null, used: false });
  }
  return index;
}

function sweepStateDir(root, strictPerms, create) {
  const dir = path.join(root, SWEEP_STATE_DIR);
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

function sweepSessions(rootInput, options = {}) {
  const { adapter, harness } = resolveAdapter(options.harness);
  const dryRun = Boolean(options.dryRun);
  const env = options.env || process.env;
  const now = typeof options.now === 'number' ? options.now : Date.now();
  const quietMs = Number.isFinite(options.quietMs) ? options.quietMs : DEFAULT_QUIET_MS;
  const staleMs = Number.isFinite(options.staleMs) ? options.staleMs : DEFAULT_STALE_MS;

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
    sessions: { seen: 0, swept: 0, unchanged: 0, subagent: 0, failed: 0 },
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

  const monthIndexes = new Map();
  const monthHookIndex = ym => {
    if (!monthIndexes.has(ym)) monthIndexes.set(ym, loadMonthHookIndex(root, harness, ym, strictPerms));
    return monthIndexes.get(ym);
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

  const sweepFile = (info, stateDir) => {
    const stat = fs.statSync(info.file);
    const cursorFile = stateDir
      ? path.join(stateDir, `${adapter.name}-${hash(`${adapter.name}\0${info.file}`).slice(0, 16)}.json`)
      : null;
    const cursor = cursorFile ? readCursor(cursorFile, strictPerms) : null;
    if (cursor && cursor.settled === true && cursor.size === stat.size && cursor.mtime_ms === stat.mtimeMs &&
        (cursor.since_ms === null || (sinceMs !== null && sinceMs >= cursor.since_ms))) {
      result.sessions.unchanged++;
      return;
    }

    const parser = adapter.createParser(info);
    const lineStats = readJsonLines(info.file, obj => parser.push(obj), () => parser.subagent === true);
    result.lines.malformed += lineStats.malformed;
    result.lines.oversized += lineStats.oversized;
    if (lineStats.partialTail) result.lines.partial_tail++;
    const parsed = parser.finish();
    const sessionId = String(parsed.sessionId || info.sessionId || '').trim().slice(0, 256);

    let settled = !lineStats.partialTail;
    const subagent = Boolean(info.subagent || parsed.subagent) ||
      isWorkerOrSubagent({ is_subagent: Boolean(info.subagent || parsed.subagent), transcript_path: info.file }, env);
    if (subagent) {
      result.sessions.subagent++;
    } else if (!sessionId) {
      result.sessions.failed++;
      settled = false;
    } else {
      result.sessions.swept++;
      // Date.now() is whole milliseconds and mtime is not, so a zero window must not compare.
      const quiet = quietMs <= 0 || now - stat.mtimeMs >= quietMs;
      const stale = now - stat.mtimeMs >= staleMs;
      const candidates = [];
      parsed.turns.forEach((turn, index) => {
        const last = index === parsed.turns.length - 1;
        // Only the last turn of a log can still be running.
        const finished = !last || (turn.complete && quiet && !lineStats.partialTail) || (stale && !lineStats.partialTail);
        if (!finished) {
          settled = false;
          return skip('incomplete');
        }
        const eventAt = toIso(turn.eventAt);
        if (!eventAt) return skip('bad_timestamp');
        if (sinceMs !== null && Date.parse(eventAt) < sinceMs) return skip('before_since');
        const prompt = normalizeText(stripInjected(turn.prompt));
        if (!prompt) return skip('injected_preamble');
        const reply = normalizeText(turn.reply);
        if (!reply) return skip('no_reply');
        if (!turn.turnId) return skip('no_turn_id');
        if (credential.test(prompt) || credential.test(reply)) return skip('possible_credential');
        if (isTrivialPair(prompt, reply)) return skip('trivial');
        candidates.push({ turnHash: hash(String(turn.turnId).trim().slice(0, 256)).slice(0, 16), eventAt, prompt, reply });
      });
      if (candidates.length) {
        candidates.sort((a, b) => (a.eventAt < b.eventAt ? -1 : a.eventAt > b.eventAt ? 1 : 0));
        const write = () => writeTurns(sessionId, candidates);
        if (dryRun) write();
        else withSessionLock(lockFilePath(root, harness, sessionId), write);
      }
    }

    if (cursorFile && !dryRun) {
      const after = fs.statSync(info.file);
      const unchanged = after.size === stat.size && after.mtimeMs === stat.mtimeMs;
      publish(runtime, cursorFile, JSON.stringify({
        schema: 1,
        size: stat.size,
        mtime_ms: stat.mtimeMs,
        settled: settled && unchanged,
        since_ms: sinceMs,
      }) + '\n', true);
    }
  };

  const writeTurns = (sessionId, candidates) => {
    const sessionShort = hash(sessionId).slice(0, 12);
    const index = loadSessionIndex(root, harness, sessionShort, strictPerms);
    let seq = index.maxSeq;
    for (const turn of candidates) {
      const existing = index.turns.get(turn.turnHash);
      if (existing) {
        skip(existing === 'import' ? 'already_imported' : 'already_captured');
        continue;
      }
      const promptKey = hash(turn.prompt);
      const sameSession = index.hookPrompts.get(promptKey) || 0;
      if (sameSession > 0) {
        index.hookPrompts.set(promptKey, sameSession - 1);
        skip('already_captured');
        continue;
      }
      const ym = monthDirFor(turn.eventAt);
      const at = Date.parse(turn.eventAt);
      const elsewhere = (monthHookIndex(ym).get(promptKey) || [])
        .find(row => !row.used && row.session !== sessionId && Math.abs(row.at - at) <= CROSS_SESSION_WINDOW_MS);
      if (elsewhere) {
        elsewhere.used = true;
        skip('already_captured');
        continue;
      }

      const sources = [
        `capture:${harness}/${sessionShort}`,
        `turn:${turn.turnHash}`,
        `prompt-len:${turn.prompt.length}`,
        `sweep:${adapter.name}`,
      ];
      const body = `## User\n\n${turn.prompt}\n\n## Assistant (${synthId})\n\n${turn.reply}`;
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
          title: buildTitle(harness, turn.prompt, turn.reply),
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
      if (!dryRun) {
        ensureDir(root, `sources/events/${ym}`, strictPerms);
        if (!publish(runtime, confinedPath(root, target.relative, strictPerms), encoded, false)) {
          // Lost a race for this name. The turn stays unwritten and the next sweep retries it.
          skip('incomplete');
          continue;
        }
      }
      index.turns.set(turn.turnHash, 'import');
      result.turns[countKey]++;
    }
  };

  if (dryRun) {
    run(sweepStateDir(root, strictPerms, false));
  } else {
    const stateDir = sweepStateDir(root, strictPerms, true);
    // One sweep per harness at a time. A second one fails fast instead of queueing.
    withFileLock(path.join(stateDir, `${adapter.name}.lock`), () => run(stateDir), { label: 'session sweep', timeoutMs: 0 });
  }

  if (result.sessions.failed > 0) result.state = 'partial';
  return result;
}

module.exports = {
  ADAPTER_NAMES,
  DEFAULT_QUIET_MS,
  DEFAULT_STALE_MS,
  readJsonLines,
  stripInjected,
  sweepSessions,
};
