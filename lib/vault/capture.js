'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { DatabaseSync } = require('node:sqlite');
const { z } = require('zod');
const { VaultError, MAX_CAPTURE_CHARS, hash, encode, decode, credential } = require('./schema');
const { MAX_FILE, IS_POSIX, ensureDir, owned, ensureConfinedRealpath, ownedRuntimeFile, readBytes, readFile, publish, confinedPath, openRoot, UnsafePathError } = require('./files');
const { policyAt } = require('./review');
const { monthDirFor, captureEvent } = require('./store');
const { originAuthority, maxPacket, decodePacket, verifySignature, eventPayload, threadReference } = require('./attestation');
const { turnLockPath, claimsEnabled, readClaims, addClaim, readTurnRecord } = require('./turn-identity');

const HARNESS_ALIASES = {
  codex: 'codex',
  claude: 'claude-code',
  'claude-code': 'claude-code',
  t3: 't3-antigravity',
  antigravity: 't3-antigravity',
  't3-antigravity': 't3-antigravity',
};

const DECISION_SIGNAL = /\b(approve|approved|decid(?:e|ed|ing)|decision|ship|merge|deploy|rollback|rule|policy|migration|cutover|blocked|error|fix(?:ed)?)\b/i;
const PATH_OR_URL_SIGNAL = /(?:https?:\/\/|t3-thread:\/\/|[./~][a-zA-Z0-9._-]+\/[a-zA-Z0-9._-]+|\b[a-zA-Z0-9_-]+\.(?:js|mjs|cjs|ts|tsx|py|md|json|toml|yml|yaml|sh|sql)\b)/;

const YM_RE = /^\d{4}\/\d{2}$/;
const STATE_MAX_BYTES = 65_536;
const MAX_TRACKED_TURNS = 16;
const CAPTURE_LEDGER = '.00system/capture-ledger.ndjson';
const CAPTURE_LEDGER_LOCK = '.00system/capture-ledger.lock';
const ROUNDS_BASELINE = '.00system/rounds-baseline.json';
const MAX_CAPTURE_LEDGER_BYTES = 32 * 1024 * 1024;
const SHA256_RE = /^[a-f0-9]{64}$/;
const noFollow = IS_POSIX && typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;

const TURN_STATE_SCHEMA = z.object({
  seq: z.number().int().min(1).max(999_999),
  ym: z.string().regex(YM_RE),
  turn_id: z.string().min(1).max(256).nullable().optional(),
  turn_hash: z.string().regex(/^[a-f0-9]{16}$/).nullable().optional(),
  event_at: z.string().datetime({ offset: true }),
  recorded_at: z.string().datetime({ offset: true }),
  sources: z.array(z.string().max(240)).max(16),
  completed: z.boolean(),
  filtered: z.boolean().default(false),
  has_prompt: z.boolean().default(true),
  prompt_len: z.number().int().min(0).max(MAX_CAPTURE_CHARS + 64).nullable().optional(),
  content_sha256: z.string().regex(/^[a-f0-9]{64}$/).nullable().optional(),
}).strict();

const SESSION_STATE_SCHEMA = z.object({
  seq: z.number().int().min(0).max(999_999),
  active: TURN_STATE_SCHEMA.nullable(),
  turns: z.array(TURN_STATE_SCHEMA).max(MAX_TRACKED_TURNS).default([]),
}).strict();

function normalizeHarnessName(name) {
  const mapped = HARNESS_ALIASES[String(name || '').toLowerCase()];
  if (!mapped) throw new VaultError(`Unsupported capture harness: ${name}`);
  return mapped;
}

function isWorkerOrSubagent(payload, env = process.env) {
  const worker = env.ZEROSYSTEM_WORKER ?? env['00SYSTEM_WORKER'];
  const disabled = env.ZEROSYSTEM_CAPTURE_DISABLE ?? env['00SYSTEM_CAPTURE_DISABLE'];
  if (worker === '1' || disabled === '1') return true;
  if (!payload || typeof payload !== 'object') return false;
  if (payload.is_subagent === true || payload.subagent === true) return true;
  if (payload.subagent_id || payload.parent_session_id || payload.agent_id) return true;
  const eventName = String(payload.hook_event_name || payload.event || payload.type || '');
  if (/^subagent/i.test(eventName)) return true;
  if (typeof payload.transcript_path === 'string' && /[/\\]subagents?[/\\]/i.test(payload.transcript_path)) return true;
  return false;
}

function extractLastAssistantFromTranscript(transcriptPath) {
  if (typeof transcriptPath !== 'string' || !transcriptPath.trim()) return '';
  try {
    if (!fs.existsSync(transcriptPath)) return '';
    const stat = fs.lstatSync(transcriptPath);
    if (!stat.isFile() || stat.size > 16 * 1024 * 1024) return '';
    const lines = fs.readFileSync(transcriptPath, 'utf8').trim().split('\n');
    for (let i = lines.length - 1; i >= Math.max(0, lines.length - 40); i--) {
      let row;
      try { row = JSON.parse(lines[i]); } catch { continue; }
      const role = row.role || row.message?.role || row.type;
      if (role !== 'assistant' && role !== 'assistant_message') continue;
      const content = row.message?.content ?? row.content ?? row.text;
      if (typeof content === 'string' && content.trim()) return content.trim();
      if (Array.isArray(content)) {
        const parts = content
          .filter(part => part && (part.type === 'text' || typeof part.text === 'string'))
          .map(part => part.text)
          .filter(Boolean);
        if (parts.length) return parts.join('\n').trim();
      }
    }
  } catch {
    // Never fail a live hook on transcript parsing errors.
  }
  return '';
}

function parseHookEvent(harness, payload, env = process.env) {
  const eventName = String(payload.hook_event_name || payload.type || payload.event || '').trim();
  const sessionId = String(
    payload.session_id || payload.thread_id || payload.conversation_id || env.T3CODE_THREAD_ID || 'default',
  ).trim();
  const turnIdRaw = payload.turn_id || payload.event_id || payload.message_id || null;
  const turnId = turnIdRaw ? String(turnIdRaw).trim().slice(0, 256) : null;
  const eventAt = typeof payload.event_at === 'string' && !Number.isNaN(Date.parse(payload.event_at))
    ? payload.event_at
    : new Date().toISOString();
  const threadLink = payload.thread_link || payload.t3_thread_link || null;
  const threadId = payload.t3_thread_id || env.T3CODE_THREAD_ID || null;
  const cwd = typeof payload.cwd === 'string' ? payload.cwd : null;

  const isPrompt = eventName === 'UserPromptSubmit' || eventName === 'owner_input_committed' || eventName === 'prompt';
  const isStop = eventName === 'Stop' || eventName === 'assistant_final_committed' || eventName === 'stop';
  if (!isPrompt && !isStop) {
    return { skip: true, reason: `ignored_event:${eventName || 'unknown'}` };
  }

  let text = '';
  if (isPrompt) {
    text = String(payload.prompt ?? payload.text ?? payload.message ?? '').trim();
  } else {
    text = String(payload.last_assistant_message ?? payload.assistant_message ?? payload.text ?? '').trim();
    if (!text && payload.transcript_path) {
      text = extractLastAssistantFromTranscript(payload.transcript_path);
    }
  }

  if (!text) return { skip: true, reason: 'empty_text' };
  // Normalize CRLF/CR to LF before truncation, encoding, and prompt_len tracking so decoded body length always matches.
  text = text.replace(/\r\n/g, '\n').replace(/\r/g, '\n');
  if (text.length > MAX_CAPTURE_CHARS) text = text.slice(0, MAX_CAPTURE_CHARS) + '\n\n[truncated]';

  return {
    skip: false,
    harness,
    phase: isPrompt ? 'prompt' : 'stop',
    sessionId,
    turnId,
    eventAt,
    text,
    threadLink,
    threadId,
    cwd,
  };
}

function isTrivialPair(promptText, replyText) {
  const p = String(promptText || '').trim();
  const r = String(replyText || '').trim();
  if (p.length >= 25 || r.length >= 150) return false;
  const combined = `${p}\n${r}`;
  if (DECISION_SIGNAL.test(combined) || PATH_OR_URL_SIGNAL.test(combined)) return false;
  return true;
}

function buildTitle(harness, promptText, replyText) {
  const firstLine = (promptText || replyText || `${harness} turn`)
    .split('\n')
    .map(line => line.trim())
    .find(Boolean) || `${harness} turn`;
  const clean = firstLine.replace(/\s+/g, ' ').replace(/[\r\n]/g, ' ');
  return clean.length > 120 ? `${clean.slice(0, 117)}...` : clean;
}

function deriveTurnIdentity(harness, sessionShort, seq, ym) {
  if (!YM_RE.test(ym)) throw new VaultError('Invalid capture month directory.');
  const seqStr = String(seq).padStart(4, '0');
  const id = `${harness}-${sessionShort}-${seqStr}`;
  const relative = `sources/events/${ym}/${id}.md`;
  return { id, relative };
}

function stateFilePath(root, harness, sessionId) {
  return path.join(root, '.00system', 'capture-state', `${harness}-${hash(sessionId).slice(0, 16)}.json`);
}

function lockFilePath(root, harness, sessionId) {
  return path.join(root, '.00system', 'capture-state', `${harness}-${hash(sessionId).slice(0, 16)}.lock`);
}

const activeFileLocks = new Set();
const LEGACY_LOCK_STALE_MS = 15_000;

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code !== 'ESRCH';
  }
}

function assertSafeLockFile(lockPath, label) {
  for (const suffix of ['', '-journal', '-wal', '-shm']) {
    const candidate = lockPath + suffix;
    const stat = fs.lstatSync(candidate, { throwIfNoEntry: false });
    if (!stat) continue;
    if (stat.isSymbolicLink()) {
      throw new UnsafePathError(`Symbolic links are not allowed in ${label} lock.`);
    }
    if (!stat.isFile()) {
      throw new UnsafePathError(`${label} lock path must be a regular file.`);
    }
    if (IS_POSIX && stat.uid !== process.getuid()) {
      throw new UnsafePathError(`${label} lock must belong to the current user.`);
    }
  }
}

// Kernel-enforced mutual exclusion via zero-byte SQLite exclusive lock (OS fcntl/flock/LockFileEx).
// The lock file is never unlinked (no check-then-unlink races) and the OS kernel releases locks
// immediately on process exit or crash (no mtime-based stale-lock reclamation).
// Any leftover plain-PID lockfile from pre-upgrade versions is upgraded in place via ftruncate(0).
function withFileLock(lockPath, fn, { label = 'capture session state', timeoutMs = 15_000 } = {}) {
  const safeTimeout = Math.max(0, Math.floor(Number(timeoutMs) || 0));
  const deadline = Date.now() + safeTimeout;
  let openStat;

  while (true) {
    assertSafeLockFile(lockPath, label);
    // Check intra-process re-entry via lstat BEFORE opening an fd: on POSIX, closing a second fd
    // on the same inode would release an fcntl lock already held by this process.
    const preStat = fs.lstatSync(lockPath, { throwIfNoEntry: false });
    if (preStat && activeFileLocks.has(`${preStat.dev}:${preStat.ino}`)) {
      throw new VaultError(`${label} lock timed out.`);
    }

    let fd;
    try {
      fd = fs.openSync(lockPath, fs.constants.O_CREAT | fs.constants.O_RDWR | noFollow, 0o600);
    } catch (error) {
      if (error?.code === 'ELOOP') {
        throw new UnsafePathError(`Symbolic links are not allowed in ${label} lock.`);
      }
      throw error;
    }
    let waitingOnLegacy = false;
    try {
      openStat = fs.fstatSync(fd);
      if (!openStat.isFile()) {
        throw new UnsafePathError(`${label} lock path must be a regular file.`);
      }
      if (IS_POSIX && openStat.uid !== process.getuid()) {
        throw new UnsafePathError(`${label} lock must belong to the current user.`);
      }
      if (openStat.size > 0 && openStat.size <= 32) {
        const buf = Buffer.alloc(openStat.size);
        const n = fs.readSync(fd, buf, 0, openStat.size, 0);
        const raw = buf.subarray(0, n).toString('utf8');
        const legacyMatch = /^(\d+)\r?\n?$/.exec(raw);
        if (legacyMatch) {
          const legacyPid = Number(legacyMatch[1]);
          if (!isPidAlive(legacyPid) || (Date.now() - openStat.mtimeMs > LEGACY_LOCK_STALE_MS)) {
            fs.ftruncateSync(fd, 0);
          } else {
            waitingOnLegacy = true;
          }
        }
      }
    } finally {
      fs.closeSync(fd);
    }

    if (!waitingOnLegacy) break;
    if (Date.now() >= deadline) {
      throw new VaultError(`${label} lock timed out.`);
    }
    Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, Math.min(35, Math.max(1, deadline - Date.now())));
  }

  const lockKey = `${openStat.dev}:${openStat.ino}`;
  if (activeFileLocks.has(lockKey)) {
    throw new VaultError(`${label} lock timed out.`);
  }

  assertSafeLockFile(lockPath, label);
  const db = new DatabaseSync(lockPath);
  let locked = false;
  try {
    const remainingTimeout = Math.max(0, deadline - Date.now());
    db.exec(`PRAGMA busy_timeout = ${remainingTimeout};`);
    db.exec('PRAGMA journal_mode = OFF;');
    db.exec('BEGIN EXCLUSIVE');
    locked = true;
    const postStat = fs.lstatSync(lockPath);
    if (postStat.isSymbolicLink() || !postStat.isFile() ||
        postStat.dev !== openStat.dev || postStat.ino !== openStat.ino) {
      throw new UnsafePathError(`${label} lock path changed unexpectedly.`);
    }
    activeFileLocks.add(lockKey);
    return fn();
  } catch (error) {
    if (error instanceof VaultError) throw error;
    if (error?.errcode === 5 || /database is locked/i.test(error?.message || '')) {
      throw new VaultError(`${label} lock timed out.`);
    }
    if (error?.errcode === 26 || /not a database/i.test(error?.message || '')) {
      throw new UnsafePathError(`${label} lock file is corrupt or unexpected.`);
    }
    throw error;
  } finally {
    activeFileLocks.delete(lockKey);
    if (locked) {
      try { db.exec('ROLLBACK'); } catch { /* ignore */ }
    }
    try { db.close(); } catch { /* ignore */ }
  }
}

function withSessionLock(lockPath, fn) {
  return withFileLock(lockPath, fn, { label: 'capture session state', timeoutMs: 15_000 });
}

function readSessionState(file, strictPerms) {
  const stat = owned(file, 'file', strictPerms);
  if (!stat) return null;
  let parsed;
  try {
    parsed = JSON.parse(readFile(file, STATE_MAX_BYTES, strictPerms));
  } catch (error) {
    if (error instanceof VaultError) throw error;
    return null;
  }
  const validated = SESSION_STATE_SCHEMA.safeParse(parsed);
  if (!validated.success) return null;
  const data = validated.data;
  const turns = Array.isArray(data.turns) ? [...data.turns] : [];
  if (data.active && !turns.some(t => t.seq === data.active.seq)) {
    turns.push(data.active);
  }
  return { seq: data.seq, active: data.active, turns: turns.slice(-MAX_TRACKED_TURNS) };
}

function writeSessionState(runtime, statePath, nextState) {
  const serialized = JSON.stringify(nextState) + '\n';
  if (Buffer.byteLength(serialized) > STATE_MAX_BYTES) {
    throw new VaultError('Capture session state exceeds maximum size.');
  }
  publish(runtime, statePath, serialized, true);
}

function assertCaptureLedgerSafe(root, strictPerms) {
  const runtimeDir = path.join(root, '.00system');
  owned(runtimeDir, 'dir', strictPerms);
  ensureConfinedRealpath(root, runtimeDir);
  ownedRuntimeFile(root, CAPTURE_LEDGER, strictPerms);
  const lockPath = path.join(root, CAPTURE_LEDGER_LOCK);
  const lockStat = fs.lstatSync(lockPath, { throwIfNoEntry: false });
  if (lockStat) {
    if (lockStat.isSymbolicLink()) {
      throw new UnsafePathError('Symbolic links are not allowed in capture ledger lock.');
    }
    if (!lockStat.isFile()) {
      throw new UnsafePathError('Capture ledger lock must be a regular file.');
    }
  }
}

function readBaselineInfo(root, strictPerms) {
  const map = new Map();
  let initialized = false;
  const stat = ownedRuntimeFile(root, ROUNDS_BASELINE, strictPerms);
  if (!stat) return { initialized, map };
  try {
    const parsed = JSON.parse(readFile(path.join(root, ROUNDS_BASELINE), MAX_CAPTURE_LEDGER_BYTES, strictPerms));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 1) return { initialized, map };
    initialized = parsed.initialized !== false;
    const source = parsed.initialized === false ? parsed.observed : parsed.files;
    if (!source || typeof source !== 'object' || Array.isArray(source)) return { initialized: false, map };
    for (const [rel, entry] of Object.entries(source)) {
      if (!rel.startsWith('sources/events/')) continue;
      if (!entry || typeof entry !== 'object' || typeof entry.sha256 !== 'string' || !SHA256_RE.test(entry.sha256)) {
        continue;
      }
      map.set(rel, {
        path: rel,
        sha256: entry.sha256,
        status: typeof entry.status === 'string' ? entry.status : null,
        filtered: false,
      });
    }
  } catch (error) {
    if (error instanceof UnsafePathError) throw error;
    return { initialized: false, map };
  }
  return { initialized, map };
}

function writeLedgerLineLocked(root, entry) {
  const ledgerPath = path.join(root, CAPTURE_LEDGER);
  const line = Buffer.from(JSON.stringify(entry) + '\n', 'utf8');
  const fd = fs.openSync(ledgerPath, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_APPEND | noFollow, 0o600);
  try {
    fs.writeSync(fd, line, 0, line.length);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function withCaptureLedgerLock(root, strictPerms, fn) {
  assertCaptureLedgerSafe(root, strictPerms);
  return withSessionLock(path.join(root, CAPTURE_LEDGER_LOCK), () => {
    assertCaptureLedgerSafe(root, strictPerms);
    return fn();
  });
}

function parseCaptureLedgerBytes(rawBytes) {
  const entries = new Map();
  const completeHashes = new Map();
  const allHashes = new Map();
  if (!rawBytes || !rawBytes.length) return { entries, completeHashes, allHashes };
  const raw = rawBytes.toString('utf8');
  for (const line of raw.split('\n')) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let row;
    try {
      row = JSON.parse(trimmed);
    } catch {
      continue;
    }
    if (!row || typeof row !== 'object' || Array.isArray(row)) continue;
    if (typeof row.path !== 'string' || !row.path.startsWith('sources/events/')) continue;
    if (row.filtered === true) {
      entries.set(row.path, {
        path: row.path,
        id: row.id ?? null,
        status: 'filtered',
        sha256: null,
        prev_sha256: typeof row.prev_sha256 === 'string' && SHA256_RE.test(row.prev_sha256) ? row.prev_sha256 : null,
        filtered: true,
      });
    } else if (typeof row.sha256 === 'string' && SHA256_RE.test(row.sha256)) {
      const status = row.status === 'complete' ? 'complete' : 'in_flight';
      entries.set(row.path, {
        path: row.path,
        id: row.id ?? null,
        status,
        sha256: row.sha256,
        filtered: false,
      });
      let seenAll = allHashes.get(row.path);
      if (!seenAll) {
        seenAll = new Set();
        allHashes.set(row.path, seenAll);
      }
      seenAll.add(row.sha256);
      if (status === 'complete') {
        let seenComplete = completeHashes.get(row.path);
        if (!seenComplete) {
          seenComplete = new Set();
          completeHashes.set(row.path, seenComplete);
        }
        seenComplete.add(row.sha256);
      }
    }
  }
  return { entries, completeHashes, allHashes };
}

function readLedgerEntryLocked(root, relative, strictPerms) {
  const ledgerStat = ownedRuntimeFile(root, CAPTURE_LEDGER, strictPerms);
  if (!ledgerStat) return null;
  const rawBytes = readBytes(path.join(root, CAPTURE_LEDGER), MAX_CAPTURE_LEDGER_BYTES, strictPerms);
  return parseCaptureLedgerBytes(rawBytes).entries.get(relative) ?? null;
}

function readCaptureLedgerSnapshot(root, strictPerms) {
  const captureDir = path.join(root, '.00system', 'capture-state');
  if (owned(captureDir, 'dir', strictPerms)) {
    ensureConfinedRealpath(root, captureDir);
  }
  return withCaptureLedgerLock(root, strictPerms, () => {
    const ledgerStat = ownedRuntimeFile(root, CAPTURE_LEDGER, strictPerms);
    if (!ledgerStat) {
      return {
        entries: new Map(),
        completeHashes: new Map(),
        allHashes: new Map(),
        consumedBytes: 0,
        prefixSha256: hash(Buffer.alloc(0)),
      };
    }
    const rawBytes = readBytes(path.join(root, CAPTURE_LEDGER), MAX_CAPTURE_LEDGER_BYTES, strictPerms);
    const parsed = parseCaptureLedgerBytes(rawBytes);
    return {
      entries: parsed.entries,
      completeHashes: parsed.completeHashes,
      allHashes: parsed.allHashes,
      consumedBytes: rawBytes.length,
      prefixSha256: hash(rawBytes),
    };
  });
}

function compactCaptureLedger(root, runtime, strictPerms, snapshotInfo, keepEntries = null) {
  return withCaptureLedgerLock(root, strictPerms, () => {
    const ledgerPath = path.join(root, CAPTURE_LEDGER);
    const ledgerStat = ownedRuntimeFile(root, CAPTURE_LEDGER, strictPerms);
    if (!ledgerStat) {
      if (keepEntries && keepEntries.length > 0) {
        const content = keepEntries.map(entry => JSON.stringify(entry)).join('\n') + '\n';
        publish(runtime, ledgerPath, content, true);
      }
      return;
    }
    const currentBytes = readBytes(ledgerPath, MAX_CAPTURE_LEDGER_BYTES, strictPerms);
    let trailingBytes;
    const consumed = snapshotInfo?.consumedBytes ?? 0;
    if (consumed === 0) {
      trailingBytes = currentBytes;
    } else if (currentBytes.length >= consumed && hash(currentBytes.subarray(0, consumed)) === snapshotInfo.prefixSha256) {
      trailingBytes = currentBytes.subarray(consumed);
    } else {
      // Prefix changed unexpectedly; preserve all entries defensively rather than dropping concurrent captures.
      trailingBytes = currentBytes;
    }
    const keepBuf = keepEntries && keepEntries.length > 0
      ? Buffer.from(keepEntries.map(entry => JSON.stringify(entry)).join('\n') + '\n', 'utf8')
      : Buffer.alloc(0);
    const finalBuf = Buffer.concat([keepBuf, trailingBytes]);
    if (finalBuf.length === 0) {
      fs.rmSync(ledgerPath, { force: true });
    } else {
      publish(runtime, ledgerPath, finalBuf, true);
    }
  });
}

function upsertTrackedTurn(existingTurns, entry) {
  const filtered = (existingTurns || []).filter(t => t.seq !== entry.seq);
  filtered.push(entry);
  if (filtered.length <= MAX_TRACKED_TURNS) return filtered;
  // Preserve still-in-flight turns before evicting oldest completed/filtered entries.
  const inFlight = filtered.filter(t => !t.completed && !t.filtered);
  const done = filtered.filter(t => t.completed || t.filtered);
  const keepDone = Math.max(0, MAX_TRACKED_TURNS - inFlight.length);
  return [...done.slice(-keepDone), ...inFlight].slice(-MAX_TRACKED_TURNS);
}

function readCanonicalPrompt(root, harness, sessionShort, entry, strictPerms) {
  if (!entry?.has_prompt) return { text: '', ambiguous: false };
  const { relative } = deriveTurnIdentity(harness, sessionShort, entry.seq, entry.ym);
  const abs = confinedPath(root, relative, strictPerms);
  if (!owned(abs, 'file', strictPerms)) return { text: '', ambiguous: false };
  try {
    const raw = readFile(abs, MAX_FILE, strictPerms);
    const doc = decode(raw);
    const body = doc.lines.slice(doc.bodyAt + 1, -1).join('\n');
    const prefix = '## User\n\n';
    if (!body.startsWith(prefix)) return { text: '', ambiguous: false };
    const afterPrefix = body.slice(prefix.length);
    // For an in_flight record no assistant section has been appended yet, so the entire body after the heading is the prompt.
    if (doc.metadata.status === 'in_flight') return { text: afterPrefix, ambiguous: false };
    if (typeof entry.prompt_len === 'number' && entry.prompt_len >= 0 && entry.prompt_len <= afterPrefix.length) {
      return { text: afterPrefix.slice(0, entry.prompt_len), ambiguous: false };
    }
    const firstIdx = afterPrefix.indexOf('\n\n## Assistant (');
    const lastIdx = afterPrefix.lastIndexOf('\n\n## Assistant (');
    if (firstIdx !== lastIdx) {
      // Legacy completed turn without prompt-len metadata containing multiple assistant headings: refuse to guess and corrupt prompt.
      return { text: '', ambiguous: true };
    }
    return { text: firstIdx >= 0 ? afterPrefix.slice(0, firstIdx) : afterPrefix, ambiguous: false };
  } catch {
    return { text: '', ambiguous: false };
  }
}

function scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms) {
  const eventsRoot = path.join(root, 'sources/events');
  const pattern = new RegExp(`^${harness.replace(/[-]/g, '\\-')}-${sessionShort}-(\\d{4})\\.md$`);
  let maxSeq = 0;
  const files = [];
  if (!owned(eventsRoot, 'dir', strictPerms)) return { maxSeq, files };

  for (const yearEntry of fs.readdirSync(eventsRoot, { withFileTypes: true })) {
    if (!yearEntry.isDirectory() || !/^\d{4}$/.test(yearEntry.name)) continue;
    const yearPath = path.join(eventsRoot, yearEntry.name);
    if (!owned(yearPath, 'dir', strictPerms)) continue;
    for (const monthEntry of fs.readdirSync(yearPath, { withFileTypes: true })) {
      if (!monthEntry.isDirectory() || !/^\d{2}$/.test(monthEntry.name)) continue;
      const ym = `${yearEntry.name}/${monthEntry.name}`;
      const monthPath = path.join(yearPath, monthEntry.name);
      if (!owned(monthPath, 'dir', strictPerms)) continue;
      for (const entry of fs.readdirSync(monthPath, { withFileTypes: true })) {
        if (!entry.isFile()) continue;
        const m = pattern.exec(entry.name);
        if (!m) continue;
        const seq = Number(m[1]);
        if (seq > maxSeq) maxSeq = seq;
        files.push({ seq, ym, rel: `sources/events/${ym}/${entry.name}` });
      }
    }
  }
  files.sort((a, b) => a.seq - b.seq);
  return { maxSeq, files };
}

function decodeRecoveredTurn(root, fileInfo, ledgerMap, baselineMap, strictPerms) {
  const { seq, ym, rel } = fileInfo;
  const raw = readFile(confinedPath(root, rel, strictPerms), MAX_FILE, strictPerms);
  const doc = decode(raw);
  const body = doc.lines.slice(doc.bodyAt + 1, -1).join('\n');
  const turnSrc = (doc.metadata.sources || []).find(s => /^turn:[a-f0-9]{16}$/.test(s));
  const ledgerEntry = ledgerMap.get(rel);
  const baselineEntry = baselineMap.get(rel);
  const trackedEntry = ledgerEntry ?? baselineEntry ?? null;
  const isInFlight = doc.metadata.status === 'in_flight';
  const isComplete = doc.metadata.status === 'complete';
  if (!isInFlight && !isComplete && !trackedEntry) return null;

  const hasPrompt = body.startsWith('## User\n\n');
  let promptLen = null;
  if (isInFlight && hasPrompt) {
    promptLen = body.slice('## User\n\n'.length).length;
  } else if (hasPrompt) {
    const lenSrc = (doc.metadata.sources || []).find(s => /^prompt-len:\d+$/.test(s));
    if (lenSrc) promptLen = Number(lenSrc.slice('prompt-len:'.length));
  }
  const effectiveComplete = trackedEntry?.status ? trackedEntry.status === 'complete' : isComplete;
  const effectiveInFlight = trackedEntry?.status
    ? (trackedEntry.status === 'in_flight' && !trackedEntry.filtered)
    : isInFlight;
  return {
    recovered: {
      seq,
      ym,
      turn_id: null,
      turn_hash: turnSrc ? turnSrc.slice(5) : null,
      event_at: doc.metadata.event_at || doc.metadata.recorded_at,
      recorded_at: doc.metadata.recorded_at,
      sources: doc.metadata.sources,
      completed: effectiveComplete,
      filtered: Boolean(trackedEntry?.filtered),
      has_prompt: hasPrompt,
      prompt_len: promptLen,
      content_sha256: trackedEntry ? (trackedEntry.sha256 ?? null) : null,
    },
    effectiveInFlight,
    effectiveComplete,
  };
}

function findUntrackedTurnOnDisk(root, harness, sessionShort, state, incomingTurnHash, strictPerms) {
  const scan = scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms);
  let found = null;
  if (incomingTurnHash && scan.files.length > 0) {
    const trackedSeqs = new Set((state.turns || []).map(t => t.seq));
    const untracked = scan.files.filter(f => !trackedSeqs.has(f.seq));
    if (untracked.length > 0) {
      const ledgerMap = readCaptureLedgerSnapshot(root, strictPerms).entries;
      const baselineMap = readBaselineInfo(root, strictPerms).map;
      for (let i = untracked.length - 1; i >= 0; i--) {
        try {
          const decoded = decodeRecoveredTurn(root, untracked[i], ledgerMap, baselineMap, strictPerms);
          if (decoded && decoded.recovered.turn_hash === incomingTurnHash) {
            found = decoded.recovered;
            break;
          }
        } catch {
          // Ignore malformed files while still preserving scan.maxSeq against ID collision.
        }
      }
    }
  }
  return { maxSeq: scan.maxSeq, found };
}

// Recover max sequence and recent turns (both in_flight and completed) from canonical sources/events/YYYY/MM after backup restore.
function recoverStateFromCanonical(root, harness, sessionShort, strictPerms, ledgerEntries = null) {
  const scan = scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms);
  const ledgerMap = ledgerEntries ?? readCaptureLedgerSnapshot(root, strictPerms).entries;
  const baselineMap = readBaselineInfo(root, strictPerms).map;
  let activeInFlight = null;
  let latestCompleted = null;
  let turns = [];

  for (const fileInfo of scan.files) {
    try {
      const decoded = decodeRecoveredTurn(root, fileInfo, ledgerMap, baselineMap, strictPerms);
      if (!decoded) continue;
      const { recovered, effectiveInFlight, effectiveComplete } = decoded;
      turns.push(recovered);
      if (effectiveInFlight && (!activeInFlight || recovered.seq > activeInFlight.seq)) activeInFlight = recovered;
      if (effectiveComplete && (!latestCompleted || recovered.seq > latestCompleted.seq)) latestCompleted = recovered;
    } catch {
      // Keep maxSeq high so we never overwrite an existing file even if malformed.
    }
  }
  turns.sort((a, b) => a.seq - b.seq);
  if (turns.length > MAX_TRACKED_TURNS) {
    const inFlight = turns.filter(t => !t.completed);
    const done = turns.filter(t => t.completed);
    const keepDone = Math.max(0, MAX_TRACKED_TURNS - inFlight.length);
    turns = [...done.slice(-keepDone), ...inFlight].sort((a, b) => a.seq - b.seq).slice(-MAX_TRACKED_TURNS);
  }
  return { seq: scan.maxSeq, active: activeInFlight ?? latestCompleted, turns };
}

function updateRollingScratchpad(root, runtime, harness, entry, strictPerms) {
  ensureDir(root, 'sources/sessions', strictPerms);
  const scratchRel = `sources/sessions/${harness}-latest.md`;
  const scratchPath = confinedPath(root, scratchRel, strictPerms);
  const entries = [];
  if (owned(scratchPath, 'file', strictPerms)) {
    try {
      const existing = readFile(scratchPath, 65_536, strictPerms);
      const parts = existing.split(/\n---\n/).map(s => s.trim()).filter(Boolean);
      for (const part of parts) {
        if (part.startsWith('# Recent ')) continue;
        entries.push(part);
      }
    } catch { /* ignore */ }
  }
  const block = [
    `### ${entry.eventAt} (${entry.sessionShort} #${entry.seq})`,
    entry.prompt ? `**User:** ${entry.prompt.slice(0, 400)}` : null,
    entry.reply ? `**Assistant:** ${entry.reply.slice(0, 600)}` : null,
  ].filter(Boolean).join('\n');

  const marker = `(${entry.sessionShort} #${entry.seq})`;
  const idx = entries.findIndex(item => item.includes(marker));
  if (idx >= 0) entries[idx] = block;
  else entries.push(block);

  const kept = entries.slice(-10);
  const content = `# Recent ${harness} turns (rolling scratchpad)\n\n---\n\n${kept.join('\n\n---\n\n')}\n`;
  publish(runtime, scratchPath, content, true);
}

// Pure atomic filesystem paired-turn capture - NEVER opens SQLite.
// The session sweep imports turns from the harness's own logs. A hook that arrives for a turn the
// sweep already imported must neither write a second record nor rewrite the imported one.
function alreadyImported(relative) {
  return {
    state: 'already_imported',
    id: path.basename(relative, '.md'),
    path: relative,
    status: 'complete',
    source_channel: 'import',
    trust_tier: 'unattested_local',
  };
}

function isImportedRecord(root, relative, strictPerms) {
  return readTurnRecord(root, relative, strictPerms)?.metadata.source_channel === 'import';
}

// Runs a capture under the harness turn lock the sweep also takes, and keeps the turn claims the
// sweep reads. Only in a vault a sweep has run in, and only for a hook that names its turn: every
// other capture runs exactly as before.
function withTurnClaims(root, harness, normalized, strictPerms, body) {
  if (!normalized.turnId || !claimsEnabled(root, strictPerms)) return body();
  const turnHash = hash(normalized.turnId).slice(0, 16);
  return withFileLock(turnLockPath(root, harness), () => {
    // The same turn imported under another session id (a hook that names the session by thread,
    // for example). The turn id alone can repeat between sessions, so the text must agree too.
    for (const relative of readClaims(root, harness, turnHash, strictPerms)) {
      const record = readTurnRecord(root, relative, strictPerms);
      if (!record || record.turnHash !== turnHash || record.metadata.harness !== harness) continue;
      if (record.metadata.source_channel !== 'import' || record.metadata.session_id === normalized.sessionId) continue;
      const theirs = normalized.phase === 'prompt' ? record.prompt : record.reply;
      if (theirs === normalized.text) return alreadyImported(relative);
    }
    const result = body();
    if (result && typeof result.path === 'string' && ['staged', 'committed', 'updated'].includes(result.state)) {
      addClaim(root, harness, turnHash, result.path, strictPerms);
    }
    return result;
  }, { label: 'capture turn identity', timeoutMs: 15_000 });
}

function acceptLocalCapture(rootInput, { harness: rawHarness, caller: callerName, payload, env = process.env }) {
  const harness = normalizeHarnessName(rawHarness);
  if (isWorkerOrSubagent(payload, env)) {
    return { state: 'skipped', reason: 'worker_or_subagent' };
  }

  const normalized = parseHookEvent(harness, payload, env);
  if (normalized.skip) return { state: 'skipped', reason: normalized.reason };
  if (credential.test(normalized.text)) {
    return { state: 'skipped', reason: 'possible_credential' };
  }

  const { root, strictPerms } = openRoot(rootInput, true);
  const policy = policyAt(root, strictPerms);
  const runtime = path.join(root, '.00system');
  const ownerId = policy.owner || 'owner';
  const synthId = callerName || policy.callers.find(c => !c.revoked && !c.worker && !c.hook)?.synth || 'assistant';

  const sessionHash = hash(normalized.sessionId);
  const sessionShort = sessionHash.slice(0, 12);
  const statePath = stateFilePath(root, harness, normalized.sessionId);
  const lockPath = lockFilePath(root, harness, normalized.sessionId);

  const sources = [`capture:${harness}/${sessionShort}`];
  if (normalized.turnId) sources.push(`turn:${hash(normalized.turnId).slice(0, 16)}`);
  if (normalized.threadLink) {
    const ref = threadReference(normalized.threadLink);
    if (ref) sources.push(ref);
  }
  if (normalized.threadId && !sources.includes(`t3-thread-id:${normalized.threadId}`)) {
    sources.push(`t3-thread-id:${normalized.threadId}`);
  }

  return withSessionLock(lockPath, () => withTurnClaims(root, harness, normalized, strictPerms, () => {
    const existingState = readSessionState(statePath, strictPerms);
    const state = existingState ?? recoverStateFromCanonical(root, harness, sessionShort, strictPerms);
    const now = new Date().toISOString();

    const incomingTurnHash = normalized.turnId ? hash(normalized.turnId).slice(0, 16) : null;

    if (normalized.phase === 'prompt') {
      const ym = monthDirFor(normalized.eventAt);
      const monthRel = `sources/events/${ym}`;
      ensureDir(root, monthRel, strictPerms);

      // Idempotent duplicate UserPromptSubmit with same turn_id or recovered turn_hash.
      let existingTurn = normalized.turnId
        ? [...(state.turns || [])].reverse().find(t =>
          t.turn_id === normalized.turnId || (incomingTurnHash && t.turn_hash === incomingTurnHash))
        : null;
      let diskMaxSeq = state.seq || 0;
      let recoveredExisting = false;
      if (!existingTurn) {
        const diskProbe = findUntrackedTurnOnDisk(
          root,
          harness,
          sessionShort,
          state,
          normalized.turnId ? incomingTurnHash : null,
          strictPerms,
        );
        diskMaxSeq = Math.max(diskMaxSeq, diskProbe.maxSeq);
        if (diskProbe.found) {
          existingTurn = { ...diskProbe.found, turn_id: normalized.turnId };
          recoveredExisting = true;
        }
      }
      if (existingTurn && !existingTurn.filtered) {
        const { id, relative } = deriveTurnIdentity(harness, sessionShort, existingTurn.seq, existingTurn.ym);
        if (isImportedRecord(root, relative, strictPerms)) return alreadyImported(relative);
        const ledgerEntry = readCaptureLedgerSnapshot(root, strictPerms).entries.get(relative);
        const baselineInfo = readBaselineInfo(root, strictPerms);
        const baselineEntry = baselineInfo.map.get(relative);
        const expectedSha = ledgerEntry?.sha256 ?? baselineEntry?.sha256 ?? existingTurn.content_sha256 ?? null;
        let diskSha = null;
        try {
          const abs = confinedPath(root, relative, strictPerms);
          const st = owned(abs, 'file', strictPerms);
          diskSha = st ? hash(readBytes(abs, MAX_FILE, strictPerms)) : null;
        } catch (error) {
          if (error instanceof UnsafePathError) throw error;
          diskSha = null;
        }
        if (ledgerEntry?.filtered || (expectedSha && (!diskSha || diskSha !== expectedSha))) {
          return {
            state: 'conflict_modified',
            id,
            path: relative,
            source_channel: 'hook_turn',
            trust_tier: 'unattested_local',
          };
        }
        if (recoveredExisting) {
          state.seq = Math.max(state.seq || 0, diskMaxSeq, existingTurn.seq);
          state.turns = upsertTrackedTurn(state.turns, existingTurn);
          if (!state.active || existingTurn.seq >= state.active.seq) state.active = existingTurn;
          writeSessionState(runtime, statePath, state);
        }
        return {
          state: 'already_staged',
          id,
          path: relative,
          status: existingTurn.completed ? 'complete' : 'in_flight',
          source_channel: 'hook_turn',
          trust_tier: 'unattested_local',
        };
      }

      // Advance seq past any already-existing canonical file across all months to guarantee unique stable IDs.
      let seq = Math.max(state.seq || 0, diskMaxSeq) + 1;
      let identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
      while (owned(confinedPath(root, identity.relative, strictPerms), 'file', strictPerms)) {
        seq++;
        identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
      }

      const promptSources = [...sources];
      if (promptSources.length < 16) promptSources.push(`prompt-len:${normalized.text.length}`);

      const body = `## User\n\n${normalized.text}`;
      const metadata = {
        schema: 1,
        id: identity.id,
        kind: 'session',
        status: 'in_flight',
        scope: 'sources',
        author: { id: ownerId, role: 'user' },
        authority: 'user_statement',
        source_channel: 'hook_turn',
        trust_tier: 'unattested_local',
        harness,
        session_id: normalized.sessionId,
        recorded_at: now,
        event_at: normalized.eventAt,
        title: buildTitle(harness, normalized.text, ''),
        sources: promptSources,
      };

      const encoded = encode(metadata, body);
      if (Buffer.byteLength(encoded) > MAX_FILE) {
        throw new VaultError('Captured prompt exceeds vault file size limit.');
      }
      decode(encoded);
      const encodedSha = hash(encoded);
      withCaptureLedgerLock(root, strictPerms, () => {
        publish(runtime, confinedPath(root, identity.relative, strictPerms), encoded, false);
        writeLedgerLineLocked(root, {
          path: identity.relative,
          id: identity.id,
          status: 'in_flight',
          sha256: encodedSha,
          filtered: false,
        });
      });

      const newTurn = {
        seq,
        ym,
        turn_id: normalized.turnId,
        turn_hash: incomingTurnHash,
        event_at: normalized.eventAt,
        recorded_at: now,
        sources: promptSources,
        completed: false,
        filtered: false,
        has_prompt: true,
        prompt_len: normalized.text.length,
        content_sha256: encodedSha,
      };
      const nextState = {
        seq,
        active: newTurn,
        turns: upsertTrackedTurn(state.turns, newTurn),
      };
      writeSessionState(runtime, statePath, nextState);
      updateRollingScratchpad(root, runtime, harness, {
        eventAt: normalized.eventAt,
        sessionShort,
        seq,
        prompt: normalized.text,
        reply: null,
      }, strictPerms);

      return {
        state: 'staged',
        id: identity.id,
        path: identity.relative,
        status: 'in_flight',
        source_channel: 'hook_turn',
        trust_tier: 'unattested_local',
      };
    }

    // phase === 'stop'
    const trackedTurns = state.turns || [];
    let matched = null;
    let stopDiskMaxSeq = state.seq || 0;
    if (normalized.turnId) {
      matched = [...trackedTurns].reverse().find(t =>
        t.turn_id === normalized.turnId || (incomingTurnHash && t.turn_hash === incomingTurnHash)) ?? null;
      if (!matched) {
        const diskProbe = findUntrackedTurnOnDisk(
          root,
          harness,
          sessionShort,
          state,
          incomingTurnHash,
          strictPerms,
        );
        stopDiskMaxSeq = Math.max(stopDiskMaxSeq, diskProbe.maxSeq);
        if (diskProbe.found) {
          matched = { ...diskProbe.found, turn_id: normalized.turnId };
          state.seq = Math.max(state.seq || 0, stopDiskMaxSeq);
        }
      }
      if (!matched && state.active && !state.active.turn_id && !state.active.turn_hash &&
          !state.active.completed && !state.active.filtered) {
        // Pair with a turn_id-less in_flight turn only when it has neither turn_id nor recovered turn_hash.
        matched = state.active;
      }
    } else {
      matched = state.active;
      if (!matched) {
        stopDiskMaxSeq = Math.max(stopDiskMaxSeq, scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms).maxSeq);
      }
    }

    if (matched && !matched.filtered) {
      const imported = deriveTurnIdentity(harness, sessionShort, matched.seq, matched.ym).relative;
      if (isImportedRecord(root, imported, strictPerms)) {
        if (normalized.turnId) return alreadyImported(imported);
        // A Stop that names no turn cannot be matched to the import: it gets its own record.
        matched = null;
        stopDiskMaxSeq = Math.max(stopDiskMaxSeq, scanSessionFilesOnDisk(root, harness, sessionShort, strictPerms).maxSeq);
      }
    }

    // Repeated Stop on an already-filtered trivial ack stays filtered (never emits a stray standalone file),
    // and completes cleanup only when an active filtered ledger row proves an earlier unlink was interrupted.
    let matchedVerifiedSha = null;
    let matchedAlreadyCompleted = Boolean(matched?.completed);
    if (matched) {
      const { id, relative } = deriveTurnIdentity(harness, sessionShort, matched.seq, matched.ym);
      const ledgerEntry = readCaptureLedgerSnapshot(root, strictPerms).entries.get(relative);
      const baselineInfo = readBaselineInfo(root, strictPerms);
      const baselineEntry = baselineInfo.map.get(relative);
      if (ledgerEntry?.status === 'complete' || (!ledgerEntry && baselineEntry?.status === 'complete')) {
        matchedAlreadyCompleted = true;
      }

      if (matched.filtered || ledgerEntry?.filtered) {
        const retryConflict = withCaptureLedgerLock(root, strictPerms, () => {
          let currentAbs = null;
          let currentStat = null;
          try {
            currentAbs = confinedPath(root, relative, strictPerms);
            currentStat = owned(currentAbs, 'file', strictPerms);
          } catch (error) {
            if (error instanceof UnsafePathError) throw error;
            currentStat = null;
          }
          if (currentStat && currentAbs) {
            const liveLedgerEntry = readLedgerEntryLocked(root, relative, strictPerms);
            const expectedBeforeFilter = liveLedgerEntry?.filtered === true ? (liveLedgerEntry.prev_sha256 ?? null) : null;
            if (!expectedBeforeFilter || hash(readBytes(currentAbs, MAX_FILE, strictPerms)) !== expectedBeforeFilter) {
              return true;
            }
            fs.rmSync(currentAbs, { force: true });
          }
          return false;
        });
        if (retryConflict) {
          return {
            state: 'conflict_modified',
            id,
            path: relative,
            source_channel: 'hook_turn',
            trust_tier: 'unattested_local',
          };
        }
        if (!matched.filtered) {
          const updatedTurn = { ...matched, completed: true, filtered: true, content_sha256: null };
          const nextActive = state.active?.seq === matched.seq ? updatedTurn : state.active;
          writeSessionState(runtime, statePath, {
            seq: state.seq,
            active: nextActive,
            turns: upsertTrackedTurn(trackedTurns, updatedTurn),
          });
        }
        return { state: 'filtered_trivial', id };
      }

      if (!ledgerEntry && baselineEntry?.status &&
          baselineEntry.status !== 'in_flight' && baselineEntry.status !== 'complete') {
        return {
          state: 'conflict_modified',
          id,
          path: relative,
          source_channel: 'hook_turn',
          trust_tier: 'unattested_local',
        };
      }

      // Refuse to overwrite, delete, or re-bless a canonical file that was modified outside capture.
      // Monotonic freshness order: capture ledger > compacted rounds baseline > derived session state.
      const expectedSha = ledgerEntry?.sha256 ?? baselineEntry?.sha256 ?? matched.content_sha256 ?? null;
      let diskSha = null;
      try {
        const currentAbs = confinedPath(root, relative, strictPerms);
        const st = owned(currentAbs, 'file', strictPerms);
        diskSha = st ? hash(readBytes(currentAbs, MAX_FILE, strictPerms)) : null;
      } catch (error) {
        if (error instanceof UnsafePathError) throw error;
        diskSha = null;
      }
      if (expectedSha) {
        // If rounds already settled the file's absence (e.g. a trivial filter whose capture-state write
        // failed before clean rounds compacted the ledger), repair stale capture-state instead of conflicting.
        if (!diskSha && !ledgerEntry && !baselineEntry && baselineInfo.initialized) {
          const updatedTurn = { ...matched, completed: true, filtered: true, content_sha256: null };
          const nextActive = state.active?.seq === matched.seq ? updatedTurn : state.active;
          writeSessionState(runtime, statePath, {
            seq: state.seq,
            active: nextActive,
            turns: upsertTrackedTurn(trackedTurns, updatedTurn),
          });
          return { state: 'filtered_trivial', id };
        }
        if (!diskSha || diskSha !== expectedSha) {
          return {
            state: 'conflict_modified',
            id,
            path: relative,
            source_channel: 'hook_turn',
            trust_tier: 'unattested_local',
          };
        }
      }
      matchedVerifiedSha = diskSha;
    }

    const promptInfo = matched
      ? readCanonicalPrompt(root, harness, sessionShort, matched, strictPerms)
      : { text: '', ambiguous: false };

    // Legacy completed turn lacking prompt-len whose body has multiple assistant headings: keep canonical file intact idempotently.
    if (matched?.completed && promptInfo.ambiguous) {
      const { id, relative } = deriveTurnIdentity(harness, sessionShort, matched.seq, matched.ym);
      const nextState = {
        seq: Math.max(state.seq || 0, matched.seq),
        active: state.active ?? matched,
        turns: upsertTrackedTurn(trackedTurns, {
          ...matched,
          turn_id: normalized.turnId ?? matched.turn_id ?? null,
          turn_hash: incomingTurnHash ?? matched.turn_hash ?? null,
        }),
      };
      writeSessionState(runtime, statePath, nextState);
      return {
        state: 'already_committed',
        id,
        path: relative,
        status: 'complete',
        source_channel: 'hook_turn',
        trust_tier: 'unattested_local',
      };
    }

    const promptText = promptInfo.text;

    if (matched && matched.has_prompt && isTrivialPair(promptText, normalized.text)) {
      const { id, relative } = deriveTurnIdentity(harness, sessionShort, matched.seq, matched.ym);
      const filterConflict = withCaptureLedgerLock(root, strictPerms, () => {
        const liveLedger = readLedgerEntryLocked(root, relative, strictPerms);
        const liveBaseline = readBaselineInfo(root, strictPerms).map.get(relative);
        if (!liveLedger && liveBaseline?.status &&
            liveBaseline.status !== 'in_flight' && liveBaseline.status !== 'complete') {
          return true;
        }
        const activeAbs = confinedPath(root, relative, strictPerms);
        const activeStat = owned(activeAbs, 'file', strictPerms);
        const liveDiskSha = activeStat ? hash(readBytes(activeAbs, MAX_FILE, strictPerms)) : null;
        if (liveLedger?.filtered === true) {
          if (activeStat) {
            if (!liveLedger.prev_sha256 || liveDiskSha !== liveLedger.prev_sha256) return true;
            fs.rmSync(activeAbs, { force: true });
          }
          return false;
        }
        const liveExpected = liveLedger?.sha256 ?? liveBaseline?.sha256 ?? matched.content_sha256 ?? matchedVerifiedSha ?? null;
        if (liveExpected && (!liveDiskSha || liveDiskSha !== liveExpected)) {
          return true;
        }
        if (matchedVerifiedSha && liveDiskSha !== matchedVerifiedSha) {
          return true;
        }
        writeLedgerLineLocked(root, {
          path: relative,
          id,
          status: 'filtered',
          sha256: null,
          prev_sha256: liveDiskSha ?? liveExpected,
          filtered: true,
        });
        if (activeStat) {
          fs.rmSync(activeAbs, { force: true });
        }
        return false;
      });
      if (filterConflict) {
        return {
          state: 'conflict_modified',
          id,
          path: relative,
          source_channel: 'hook_turn',
          trust_tier: 'unattested_local',
        };
      }
      const updatedTurn = { ...matched, completed: true, filtered: true, content_sha256: null };
      const nextActive = state.active?.seq === matched.seq ? updatedTurn : state.active;
      const filteredState = {
        seq: state.seq,
        active: nextActive,
        turns: upsertTrackedTurn(trackedTurns, updatedTurn),
      };
      writeSessionState(runtime, statePath, filteredState);
      updateRollingScratchpad(root, runtime, harness, {
        eventAt: normalized.eventAt,
        sessionShort,
        seq: matched.seq,
        prompt: promptText,
        reply: normalized.text,
      }, strictPerms);
      return { state: 'filtered_trivial', id };
    }

    let seq;
    let ym;
    let identity;
    let isUpdate = false;

    if (matched) {
      seq = matched.seq;
      ym = matched.ym;
      identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
      ensureDir(root, `sources/events/${ym}`, strictPerms);
      isUpdate = matchedAlreadyCompleted;
    } else {
      ym = monthDirFor(normalized.eventAt);
      ensureDir(root, `sources/events/${ym}`, strictPerms);
      seq = Math.max(state.seq || 0, stopDiskMaxSeq) + 1;
      identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
      while (owned(confinedPath(root, identity.relative, strictPerms), 'file', strictPerms)) {
        seq++;
        identity = deriveTurnIdentity(harness, sessionShort, seq, ym);
      }
    }

    const mergedSources = [...new Set([...(matched?.sources || []), ...sources])].slice(0, 16);
    const body = promptText
      ? `## User\n\n${promptText}\n\n## Assistant (${synthId})\n\n${normalized.text}`
      : `## Assistant (${synthId})\n\n${normalized.text}`;

    const metadata = {
      schema: 1,
      id: identity.id,
      kind: 'session',
      status: 'complete',
      scope: 'sources',
      author: { id: synthId, role: 'assistant' },
      authority: 'assistant_report',
      source_channel: 'hook_turn',
      trust_tier: 'unattested_local',
      harness,
      session_id: normalized.sessionId,
      recorded_at: matched?.recorded_at || now,
      event_at: matched?.event_at || normalized.eventAt,
      title: buildTitle(harness, promptText, normalized.text),
      sources: mergedSources,
    };

    const encoded = encode(metadata, body);
    if (Buffer.byteLength(encoded) > MAX_FILE) {
      throw new VaultError('Captured paired turn exceeds vault file size limit.');
    }
    decode(encoded);
    const encodedSha = hash(encoded);
    const publishConflict = withCaptureLedgerLock(root, strictPerms, () => {
      if (matched) {
        const liveLedger = readLedgerEntryLocked(root, identity.relative, strictPerms);
        const liveBaseline = readBaselineInfo(root, strictPerms).map.get(identity.relative);
        if (liveLedger?.filtered === true) return true;
        if (!liveLedger && liveBaseline?.status &&
            liveBaseline.status !== 'in_flight' && liveBaseline.status !== 'complete') {
          return true;
        }
        const liveExpected = liveLedger?.sha256 ?? liveBaseline?.sha256 ?? matched.content_sha256 ?? matchedVerifiedSha ?? null;
        const currentAbs = confinedPath(root, identity.relative, strictPerms);
        const st = owned(currentAbs, 'file', strictPerms);
        const liveDiskSha = st ? hash(readBytes(currentAbs, MAX_FILE, strictPerms)) : null;
        if (liveExpected && (!liveDiskSha || liveDiskSha !== liveExpected)) {
          return true;
        }
        if (matchedVerifiedSha && liveDiskSha !== matchedVerifiedSha) {
          return true;
        }
      }
      publish(runtime, confinedPath(root, identity.relative, strictPerms), encoded, Boolean(matched));
      writeLedgerLineLocked(root, {
        path: identity.relative,
        id: identity.id,
        status: 'complete',
        sha256: encodedSha,
        filtered: false,
      });
      return false;
    });
    if (publishConflict) {
      return {
        state: 'conflict_modified',
        id: identity.id,
        path: identity.relative,
        source_channel: 'hook_turn',
        trust_tier: 'unattested_local',
      };
    }

    const completedTurn = {
      seq,
      ym,
      turn_id: normalized.turnId ?? matched?.turn_id ?? null,
      turn_hash: incomingTurnHash ?? matched?.turn_hash ?? null,
      event_at: metadata.event_at,
      recorded_at: metadata.recorded_at,
      sources: mergedSources,
      completed: true,
      filtered: false,
      has_prompt: Boolean(promptText),
      prompt_len: promptText ? promptText.length : 0,
      content_sha256: encodedSha,
    };
    // Preserve an unrelated still-in-flight active prompt when a delayed/mismatched Stop writes a standalone reply.
    const preserveExistingActive = Boolean(
      !matched && state.active && !state.active.completed && !state.active.filtered,
    );
    const nextActive = preserveExistingActive
      ? state.active
      : (state.active && matched && state.active.seq !== matched.seq && !state.active.completed && !state.active.filtered
        ? state.active
        : completedTurn);

    const nextState = {
      seq: Math.max(state.seq || 0, seq),
      active: nextActive,
      turns: upsertTrackedTurn(trackedTurns, completedTurn),
    };
    writeSessionState(runtime, statePath, nextState);
    updateRollingScratchpad(root, runtime, harness, {
      eventAt: normalized.eventAt,
      sessionShort,
      seq,
      prompt: promptText || null,
      reply: normalized.text,
    }, strictPerms);

    return {
      state: isUpdate ? 'updated' : 'committed',
      id: identity.id,
      path: identity.relative,
      status: 'complete',
      source_channel: 'hook_turn',
      trust_tier: 'unattested_local',
    };
  }));
}

// Strict Ed25519 signed capture hook (preserved for strict vaults).
function acceptSignedHook(rootInput, principal, value) {
  const { root, strictPerms } = openRoot(rootInput);
  const policy = policyAt(root, strictPerms);
  const caller = policy.callers.find(entry => entry.name === principal);
  if (!caller?.hook?.public_key || caller.revoked || caller.writer?.state !== 'active' || !caller.scopes.includes('sources')) {
    throw new VaultError('Signed capture hook is paused or unavailable.');
  }
  const { input, signature } = decodePacket(value, principal);
  let valid;
  try {
    valid = verifySignature(caller, input, signature);
  } catch {
    throw new VaultError('Invalid capture hook verification key.');
  }
  if (!valid) throw new VaultError('Capture hook signature does not match its pinned key.');
  if (input.harness !== caller.hook.harness) throw new VaultError('Hook event came from the wrong harness.');
  if (!Object.hasOwn(originAuthority, input.origin)) {
    return { state: 'skipped', reason: 'Origin is outside automatic capture.' };
  }
  if (caller.writer.authority !== originAuthority[input.origin] ||
      (input.origin === 'typed_owner' && caller.writer.author.id !== policy.owner)) {
    throw new VaultError('Hook is not permitted to attest this event origin.');
  }
  if (input.origin === 'outside' && !input.source) throw new VaultError('Outside text requires a source.');
  const { schema, text, event_at, ...claims } = input;
  return captureEvent(root, principal, caller.writer, eventPayload(input), policy, {
    ...claims,
    signature,
  }, {
    source_channel: 'hook_turn',
    trust_tier: 'ed25519_attested',
    strictPerms,
  });
}

async function readStdinJson(stdin = process.stdin) {
  const chunks = [];
  let length = 0;
  for await (const chunk of stdin) {
    length += chunk.length;
    if (length > maxPacket) throw new VaultError('Capture input exceeds its byte limit.');
    chunks.push(chunk);
  }
  const raw = new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)).trim();
  if (!raw) throw new VaultError('Capture input is empty.');
  try {
    return JSON.parse(raw);
  } catch {
    throw new VaultError('Capture input is not valid JSON.');
  }
}

async function captureLocalFromStdin(rootInput, options, stdin = process.stdin) {
  const payload = await readStdinJson(stdin);
  return acceptLocalCapture(rootInput, { ...options, payload });
}

async function captureSignedFromStdin(rootInput, principal, stdin = process.stdin) {
  const payload = await readStdinJson(stdin);
  return acceptSignedHook(rootInput, principal, payload);
}

module.exports = {
  CAPTURE_LEDGER,
  withFileLock,
  normalizeHarnessName,
  isWorkerOrSubagent,
  isTrivialPair,
  buildTitle,
  deriveTurnIdentity,
  lockFilePath,
  withSessionLock,
  scanSessionFilesOnDisk,
  readCaptureLedgerSnapshot,
  compactCaptureLedger,
  acceptLocalCapture,
  acceptSignedHook,
  captureLocalFromStdin,
  captureSignedFromStdin,
};
