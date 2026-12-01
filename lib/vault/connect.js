'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { randomUUID } = require('node:crypto');
const TOML = require('smol-toml');
const { VaultError, slug, checked } = require('./schema');
const { openRoot, ensureDir, publish, owned } = require('./files');
const { policyAt } = require('./review');
const { codingSettings } = require('../coding/settings');
const { isOwnEntry } = require('../coding/entry');

const INDEX_JS = path.resolve(__dirname, '..', '..', 'index.js');
const TEMPLATES_DIR = path.resolve(__dirname, '..', '..', 'templates');
const HOOK_MARKER = '00system';

function normalizeTarget(name) {
  const raw = String(name || '').toLowerCase();
  if (raw === 'codex') return 'codex';
  if (raw === 'claude' || raw === 'claude-code') return 'claude';
  if (raw === 'antigravity' || raw === 't3' || raw === 't3-antigravity') return 'antigravity';
  throw new VaultError(`Unsupported harness: ${name}. Choose codex, claude, or antigravity.`);
}

// A tool's own config-directory override. It describes the current user, so it is
// ignored when a caller asks about some other home directory.
function overrideDir(name, home) {
  const value = home === os.homedir() ? process.env[name] : '';
  return value ? path.resolve(value) : null;
}

function defaultHarnessPaths(target, home = os.homedir()) {
  if (target === 'codex') {
    const dir = overrideDir('CODEX_HOME', home) || path.join(home, '.codex');
    return {
      configPath: path.join(dir, 'config.toml'),
      hooksPath: path.join(dir, 'hooks.json'),
    };
  }
  if (target === 'claude') {
    const custom = overrideDir('CLAUDE_CONFIG_DIR', home);
    return {
      configPath: custom ? path.join(custom, '.claude.json') : path.join(home, '.claude.json'),
      hooksPath: path.join(custom || path.join(home, '.claude'), 'settings.json'),
    };
  }
  return {
    configPath: path.join(home, '.gemini', 'antigravity', 'mcp_config.json'),
    hooksPath: null,
  };
}

function atomicWriteExternal(filePath, content, backupPrefix = '00system') {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  let backupPath = null;
  let mode = 0o600;
  if (fs.existsSync(filePath)) {
    const stat = fs.lstatSync(filePath);
    mode = stat.mode & 0o777;
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    backupPath = `${filePath}.before-${backupPrefix}-${stamp}`;
    fs.copyFileSync(filePath, backupPath);
    try { fs.chmodSync(backupPath, mode); } catch { /* windows */ }
  }
  const staged = path.join(dir, `.${path.basename(filePath)}.${randomUUID()}.tmp`);
  try {
    const fd = fs.openSync(staged, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL, mode);
    try {
      fs.writeFileSync(fd, content, 'utf8');
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    fs.renameSync(staged, filePath);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return backupPath;
}

function isZeroSystemServer(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  if (typeof entry.command !== 'string' || !entry.command.trim()) return false;
  const args = Array.isArray(entry.args) ? entry.args.filter(a => typeof a === 'string') : [];
  const cmdBase = path.basename(entry.command).toLowerCase();

  if (cmdBase === '00system' || cmdBase === '00system.cmd' || cmdBase === '00system.exe') {
    return (args[0] === 'memory' || args[0] === 'vault') && args[1] === 'stdio';
  }

  const nodeLaunchers = new Set(['node', 'node.exe', 'nodejs', 'bun', 'deno']);
  const npxLaunchers = new Set(['npx', 'npx.cmd']);
  const isNode = nodeLaunchers.has(cmdBase) || entry.command === process.execPath;
  const isNpx = npxLaunchers.has(cmdBase);
  if (!isNode && !isNpx) return false;

  const nodeFlagsWithValue = new Set([
    '-r', '--require', '--import', '--loader', '--experimental-loader',
    '-C', '--conditions', '--env-file', '--env-file-if-exists',
    '--title', '--redirect-warnings', '--input-type', '--cpu-prof-dir',
    '--cpu-prof-name', '--heap-prof-dir', '--heap-prof-name', '--diagnostic-dir',
    '--max-http-header-size', '--heapsnapshot-signal', '--report-dir',
    '--report-directory', '--report-filename', '--report-signal',
  ]);
  const npxFlagsWithValue = new Set(['-p', '--package', '-c', '--call', '--cache', '--userconfig']);

  const nodeInlineOrNonFileFlags = new Set([
    '-e', '--eval', '-p', '--print', '-i', '--interactive',
    '-c', '--check', '-v', '--version', '-h', '--help',
  ]);
  const npxInlineOrNonFileFlags = new Set(['-c', '--call', '-h', '--help', '-v', '--version']);

  let entryIdx = -1;
  for (let i = 0; i < args.length; i++) {
    const token = args[i];
    if (token === '--') {
      entryIdx = i + 1 < args.length ? i + 1 : -1;
      break;
    }
    if (token.startsWith('-')) {
      const eqIdx = token.indexOf('=');
      const flagName = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
      if (isNode) {
        if (nodeInlineOrNonFileFlags.has(flagName)) return false;
        if (!token.startsWith('--') && /^-[a-zA-Z]*[epicvh]/.test(flagName)) return false;
      }
      if (isNpx && npxInlineOrNonFileFlags.has(flagName)) {
        return false;
      }
      if (eqIdx < 0) {
        if ((isNode && nodeFlagsWithValue.has(flagName)) || (isNpx && npxFlagsWithValue.has(flagName))) {
          i++;
        }
      }
      continue;
    }
    entryIdx = i;
    break;
  }

  if (entryIdx < 0 || entryIdx + 2 >= args.length) return false;
  const entryArg = args[entryIdx];
  const sub = args[entryIdx + 1];
  const mode = args[entryIdx + 2];
  if ((sub !== 'memory' && sub !== 'vault') || mode !== 'stdio') return false;

  const base = path.basename(entryArg).toLowerCase();
  if (base === '00system' || base === '00system.js') return true;
  if (base === 'index.js') {
    return entryArg.includes('00system') || path.resolve(entryArg) === INDEX_JS;
  }
  return false;
}

function shellQuote(value) {
  return `'${String(value).replace(/'/g, `'\\''`)}'`;
}

function buildCaptureCommand(nodeBin, indexJs, root, harness, synth) {
  return [
    shellQuote(nodeBin),
    '--no-warnings=ExperimentalWarning',
    shellQuote(indexJs),
    'memory',
    'capture',
    '--root',
    shellQuote(root),
    '--harness',
    shellQuote(harness),
    '--caller',
    shellQuote(synth),
    '2>/dev/null || true',
  ].join(' ');
}

function isZeroSystemHookCommand(command) {
  if (typeof command !== 'string') return false;
  return command.includes('memory capture') && (command.includes(HOOK_MARKER) || command.includes('index.js'));
}

// No `|| true` and no stderr redirect: exit code 2 plus a reason is how the guard blocks.
function buildGuardCommand(nodeBin, indexJs, root) {
  return [
    shellQuote(nodeBin),
    '--no-warnings=ExperimentalWarning',
    shellQuote(indexJs),
    'guard',
    'hook',
    '--root',
    shellQuote(root),
  ].join(' ');
}

// One word as shellQuote() writes it.
const QUOTED = String.raw`'[^']*(?:'\\''[^']*)*'`;
const GUARD_COMMAND = new RegExp(`^${QUOTED} --no-warnings=ExperimentalWarning (${QUOTED}) guard hook --root ${QUOTED}$`);

// Ownership decides what gets removed, so it takes the exact shape buildGuardCommand()
// writes plus a script that is really ours. Anything else belongs to someone else.
function isZeroSystemGuardCommand(command) {
  const match = typeof command === 'string' ? GUARD_COMMAND.exec(command) : null;
  return Boolean(match) && isOwnEntry(match[1].slice(1, -1).replaceAll(`'\\''`, `'`));
}

function ensureSynthRegistered(root, synthName, strictPerms) {
  const synth = checked(slug, synthName, 'Invalid synth/caller name.');
  const policy = policyAt(root, strictPerms);
  const runtime = path.join(root, '.00system');

  const synthDirRel = `crew/${synth}`;
  ensureDir(root, synthDirRel, strictPerms);
  for (const file of ['soul.md', 'voice.md']) {
    const target = path.join(root, synthDirRel, file);
    if (!owned(target, 'file', strictPerms)) {
      const tplPath = path.join(TEMPLATES_DIR, file);
      const fallback = `# ${synth} ${file.replace('.md', '')}\n\nClear, direct, honest.\n`;
      const content = fs.existsSync(tplPath) ? fs.readFileSync(tplPath, 'utf8') : fallback;
      publish(runtime, target, content, false);
    }
  }

  let changed = false;
  const next = JSON.parse(JSON.stringify(policy));
  const existing = next.callers.find(c => c.name === synth);
  if (!existing) {
    next.callers.push({
      name: synth,
      synth,
      worker: false,
      scopes: ['atlas', 'sources'],
      writer: {
        state: 'active',
        channel: 'model',
        author: { id: synth, role: 'assistant' },
        authority: 'assistant_report',
      },
    });
    changed = true;
  } else if (existing.revoked) {
    throw new VaultError(`Caller '${synth}' is revoked in crew/registrations.json.`);
  }

  if (changed) {
    publish(runtime, path.join(root, 'crew/registrations.json'), JSON.stringify(next, null, 2) + '\n', true);
  }
  return { synth, registered_new: changed };
}

// Syntax-aware TOML table key parser (handles bare, quoted, and dotted segments like [mcp_servers."memory".env]).
function parseTomlHeaderKeys(headerInner) {
  try {
    const probe = TOML.parse(`[${headerInner}]\n__k = 1\n`);
    const keys = [];
    let cur = probe;
    while (cur && typeof cur === 'object' && !Object.hasOwn(cur, '__k')) {
      const names = Object.keys(cur);
      if (names.length !== 1) return null;
      keys.push(names[0]);
      cur = cur[names[0]];
    }
    return keys;
  } catch {
    return null;
  }
}

function isMemoryServerTable(keys) {
  return Array.isArray(keys) && keys.length >= 2 && keys[0] === 'mcp_servers' && keys[1] === 'memory';
}

// Syntax-aware TOML section scanner: respects basic/literal/multiline strings and comments so `[...]` inside
// multiline strings is NEVER mistaken for a table header.
function scanTomlSections(text) {
  const sections = [];
  let sectionStart = 0;
  let sectionKeys = null;

  let i = 0;
  let lineStart = true;
  let state = 'normal'; // 'normal' | 'basic' | 'literal' | 'ml_basic' | 'ml_literal' | 'comment'

  while (i < text.length) {
    const ch = text[i];

    if (state === 'comment') {
      if (ch === '\n') {
        state = 'normal';
        lineStart = true;
      }
      i++;
      continue;
    }

    if (state === 'ml_basic') {
      if (ch === '\\') { i += 2; continue; }
      if (text.startsWith('"""', i)) {
        state = 'normal';
        i += 3;
        continue;
      }
      i++;
      continue;
    }

    if (state === 'ml_literal') {
      if (text.startsWith("'''", i)) {
        state = 'normal';
        i += 3;
        continue;
      }
      i++;
      continue;
    }

    if (state === 'basic') {
      if (ch === '\\') { i += 2; continue; }
      if (ch === '"') { state = 'normal'; }
      else if (ch === '\n') { state = 'normal'; lineStart = true; }
      i++;
      continue;
    }

    if (state === 'literal') {
      if (ch === "'") { state = 'normal'; }
      else if (ch === '\n') { state = 'normal'; lineStart = true; }
      i++;
      continue;
    }

    // state === 'normal'
    if (lineStart) {
      if (ch === ' ' || ch === '\t' || ch === '\r') { i++; continue; }
      if (ch === '\n') { i++; continue; }
      if (ch === '[') {
        const lineEnd = text.indexOf('\n', i);
        const rawLine = lineEnd === -1 ? text.slice(i) : text.slice(i, lineEnd);
        const isArrayTable = rawLine.startsWith('[[');
        if (!isArrayTable) {
          // Find closing `]` outside quotes on this header line.
          let j = 1;
          let inQ = null;
          let closeIdx = -1;
          while (j < rawLine.length) {
            const c = rawLine[j];
            if (inQ === '"') {
              if (c === '\\') { j += 2; continue; }
              if (c === '"') inQ = null;
            } else if (inQ === "'") {
              if (c === "'") inQ = null;
            } else {
              if (c === '"' || c === "'") inQ = c;
              else if (c === '#') break;
              else if (c === ']') { closeIdx = j; break; }
            }
            j++;
          }
          if (closeIdx > 1) {
            const inner = rawLine.slice(1, closeIdx).trim();
            const keys = parseTomlHeaderKeys(inner);
            if (keys) {
              sections.push({ keys: sectionKeys, text: text.slice(sectionStart, i) });
              sectionStart = i;
              sectionKeys = keys;
              i = lineEnd === -1 ? text.length : lineEnd + 1;
              lineStart = true;
              continue;
            }
          }
        }
      }
      lineStart = false;
    }

    if (ch === '#') { state = 'comment'; i++; continue; }
    if (text.startsWith('"""', i)) { state = 'ml_basic'; i += 3; continue; }
    if (text.startsWith("'''", i)) { state = 'ml_literal'; i += 3; continue; }
    if (ch === '"') { state = 'basic'; i++; continue; }
    if (ch === "'") { state = 'literal'; i++; continue; }
    if (ch === '\n') { lineStart = true; }
    i++;
  }

  sections.push({ keys: sectionKeys, text: text.slice(sectionStart) });
  return sections;
}

function stripMemoryForCompare(obj) {
  const copy = structuredClone(obj);
  if (copy?.mcp_servers && typeof copy.mcp_servers === 'object') {
    delete copy.mcp_servers.memory;
    if (Object.keys(copy.mcp_servers).length === 0) delete copy.mcp_servers;
  }
  return copy;
}

function assertOnlyMemoryChanged(beforeParsed, afterParsed) {
  if (!isDeepStrictEqual(stripMemoryForCompare(beforeParsed), stripMemoryForCompare(afterParsed))) {
    throw new VaultError('Refusing to write Codex config: unrelated settings would have changed.');
  }
}

function formatCodexMemorySection(nodeBin, args) {
  return [
    '[mcp_servers.memory]',
    `command = ${JSON.stringify(nodeBin)}`,
    `args = [${args.map(a => JSON.stringify(a)).join(', ')}]`,
  ].join('\n');
}

function upsertCodexToml(originalText, nodeBin, args, force = false) {
  const before = originalText.trim() ? TOML.parse(originalText) : {};
  const existing = before?.mcp_servers?.memory;
  if (existing && !isZeroSystemServer(existing) && !force) {
    throw new VaultError('Existing [mcp_servers.memory] in Codex config does not belong to 00system. Pass --force to replace it.');
  }

  const sections = scanTomlSections(originalText);
  const kept = sections.filter(section => !isMemoryServerTable(section.keys));
  const joined = kept.map(section => section.text).join('').replace(/\n+$/, '');
  const block = formatCodexMemorySection(nodeBin, args);
  const updated = joined ? `${joined}\n\n${block}\n` : `${block}\n`;

  const after = TOML.parse(updated);
  assertOnlyMemoryChanged(before, after);
  if (!after?.mcp_servers?.memory || after.mcp_servers.memory.command !== nodeBin) {
    throw new VaultError('Failed to verify updated Codex TOML.');
  }
  return updated;
}

function removeCodexToml(originalText) {
  const before = originalText.trim() ? TOML.parse(originalText) : {};
  const existing = before?.mcp_servers?.memory;
  if (!existing) return { changed: false, content: originalText };
  if (!isZeroSystemServer(existing)) {
    throw new VaultError('Existing [mcp_servers.memory] in Codex config does not belong to 00system; refusing to remove it.');
  }

  const sections = scanTomlSections(originalText);
  const kept = sections.filter(section => !isMemoryServerTable(section.keys));
  // Preserve kept sections verbatim so unrelated multiline strings containing blank lines are never mutated.
  let updated = kept.map(section => section.text).join('').replace(/^\n+/, '');
  updated = updated.trim() ? updated.replace(/\n*$/, '\n') : '';
  const after = updated.trim() ? TOML.parse(updated) : {};
  assertOnlyMemoryChanged(before, after);
  if (after?.mcp_servers?.memory !== undefined) {
    throw new VaultError('Failed to remove [mcp_servers.memory] cleanly from Codex config (inline table or unsupported syntax).');
  }
  return { changed: true, content: updated };
}

// Surgical hook editor: removes ONLY individual 00system commands inside a hook group, keeping sibling commands intact.
function stripOwnedHooksFromGroups(groups, isOwned = isZeroSystemHookCommand) {
  let changed = false;
  const result = [];
  for (const group of groups) {
    if (!group || !Array.isArray(group.hooks)) {
      result.push(group);
      continue;
    }
    const keptHooks = group.hooks.filter(h => !isOwned(h?.command));
    if (keptHooks.length !== group.hooks.length) changed = true;
    if (keptHooks.length > 0) {
      result.push({ ...group, hooks: keptHooks });
    }
  }
  return { changed, groups: result };
}

function upsertHooksJson(existingObj, command) {
  const next = existingObj && typeof existingObj === 'object' ? JSON.parse(JSON.stringify(existingObj)) : {};
  if (!next.hooks || typeof next.hooks !== 'object') next.hooks = {};
  for (const eventName of ['UserPromptSubmit', 'Stop']) {
    const existingGroups = Array.isArray(next.hooks[eventName]) ? next.hooks[eventName] : [];
    const cleaned = stripOwnedHooksFromGroups(existingGroups).groups;
    cleaned.push({ hooks: [{ type: 'command', command, timeout: 10 }] });
    next.hooks[eventName] = cleaned;
  }
  return next;
}

function upsertGuardHook(existingObj, command) {
  const next = existingObj && typeof existingObj === 'object' ? JSON.parse(JSON.stringify(existingObj)) : {};
  if (!next.hooks || typeof next.hooks !== 'object') next.hooks = {};
  const groups = Array.isArray(next.hooks.PreToolUse) ? next.hooks.PreToolUse : [];
  const desired = { matcher: 'Bash', hooks: [{ type: 'command', command, timeout: 10 }] };
  const ours = groups.filter(group => Array.isArray(group?.hooks) && group.hooks.some(h => isZeroSystemGuardCommand(h?.command)));
  // Leave an identical entry where it is: rewriting it would only churn backups and hook trust.
  if (ours.length === 1 && isDeepStrictEqual(ours[0], desired)) return next;
  next.hooks.PreToolUse = [...stripOwnedHooksFromGroups(groups, isZeroSystemGuardCommand).groups, desired];
  return next;
}

function removeHooksJson(existingObj, isOwned = command => isZeroSystemHookCommand(command) || isZeroSystemGuardCommand(command)) {
  if (!existingObj || typeof existingObj !== 'object' || !existingObj.hooks) {
    return { changed: false, data: existingObj };
  }
  const next = JSON.parse(JSON.stringify(existingObj));
  let changed = false;
  for (const eventName of Object.keys(next.hooks)) {
    if (!Array.isArray(next.hooks[eventName])) continue;
    const res = stripOwnedHooksFromGroups(next.hooks[eventName], isOwned);
    if (res.changed) changed = true;
    next.hooks[eventName] = res.groups;
  }
  return { changed, data: next };
}

function upsertJsonMcp(existingObj, nodeBin, args, force = false) {
  const next = existingObj && typeof existingObj === 'object' ? JSON.parse(JSON.stringify(existingObj)) : {};
  if (!next.mcpServers || typeof next.mcpServers !== 'object') next.mcpServers = {};
  const existing = next.mcpServers.memory;
  if (existing && !isZeroSystemServer(existing) && !force) {
    throw new VaultError('Existing mcpServers.memory does not belong to 00system. Pass --force to replace it.');
  }
  next.mcpServers.memory = { command: nodeBin, args };
  return next;
}

function removeJsonMcp(existingObj) {
  if (!existingObj || typeof existingObj !== 'object' || !existingObj.mcpServers?.memory) {
    return { changed: false, data: existingObj };
  }
  if (!isZeroSystemServer(existingObj.mcpServers.memory)) {
    throw new VaultError('Existing mcpServers.memory does not belong to 00system; refusing to remove it.');
  }
  const next = JSON.parse(JSON.stringify(existingObj));
  delete next.mcpServers.memory;
  return { changed: true, data: next };
}

// Checked before any read: a pipe at this path would never return.
function regularFileExists(filePath) {
  const stat = fs.statSync(filePath, { throwIfNoEntry: false });
  if (stat && !stat.isFile()) {
    throw new VaultError(`${filePath} is not a regular file. Replace it with a regular file, then retry.`);
  }
  return Boolean(stat);
}

function readJsonOrEmpty(filePath) {
  if (!regularFileExists(filePath)) return {};
  try {
    return JSON.parse(fs.readFileSync(filePath, 'utf8'));
  } catch (error) {
    throw new VaultError(`Failed to parse JSON file ${filePath}: ${error.message}`);
  }
}

function resolveDefaultSynth(root, strictPerms) {
  try {
    const policy = policyAt(root, strictPerms);
    const first = policy.callers.find(
      c => !c.revoked && !c.worker && !c.hook && c.synth !== 'zero' && c.name !== 'zero',
    );
    if (first?.name) return first.name;
  } catch {
    // Fall back to default template caller name.
  }
  return 'assistant';
}

const isPlainObject = value => Boolean(value) && typeof value === 'object' && !Array.isArray(value);

// Reads a hooks file the guard is about to edit. Anything we could not write back
// faithfully is refused here, before any file changes.
function readGuardHooks(hooksPath) {
  const stat = fs.lstatSync(hooksPath, { throwIfNoEntry: false });
  if (!stat) return {};
  if (!stat.isFile()) {
    throw new VaultError(`${hooksPath} is a symbolic link or not a regular file, so the coding guard hook was not changed. Replace it with a regular file, then retry.`);
  }
  const data = readJsonOrEmpty(hooksPath);
  const hooks = isPlainObject(data) ? data.hooks : null;
  const valid = isPlainObject(data)
    && (data.hooks === undefined || isPlainObject(hooks))
    && (hooks?.PreToolUse === undefined || Array.isArray(hooks.PreToolUse));
  if (!valid) {
    throw new VaultError(`${hooksPath} does not have the expected hooks layout, so the coding guard hook was not changed. Fix the file, then retry.`);
  }
  return data;
}

function mentionsGuard(hooksPath) {
  return regularFileExists(hooksPath) && fs.readFileSync(hooksPath, 'utf8').includes('guard hook');
}

function hasOwnedHooks(hooksPath) {
  if (!hooksPath || !fs.existsSync(hooksPath)) return false;
  try {
    const existing = readJsonOrEmpty(hooksPath);
    if (!existing || typeof existing !== 'object' || !existing.hooks || typeof existing.hooks !== 'object') {
      return false;
    }
    for (const groups of Object.values(existing.hooks)) {
      if (!Array.isArray(groups)) continue;
      for (const group of groups) {
        if (!group || !Array.isArray(group.hooks)) continue;
        if (group.hooks.some(h => isZeroSystemHookCommand(h?.command))) return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

// What coding guardrails mean on one harness, in words a human can act on.
function guardHookReport(target, wanted) {
  if (!wanted) return { guard_hook: 'off' };
  if (!defaultHarnessPaths(target).hooksPath) {
    return {
      guard_hook: 'unavailable',
      guard_note: `Coding guardrails are rules-only (prompt-governed) on ${target}: it has no command hooks. Agents can still call \`00system guard\`.`,
    };
  }
  if (target === 'codex') {
    return {
      guard_hook: 'installed_needs_trust',
      guard_note: 'Codex skips new or changed hooks until you review and trust them: run `/hooks` inside Codex.',
    };
  }
  return { guard_hook: 'installed', guard_note: 'Claude Code guard hook installed (PreToolUse, Bash).' };
}

// Add the guard hook to an already-connected harness without touching its MCP config.
function planGuardHook(rawTarget, root, { homeDir, nodeBin = process.execPath, indexJs = INDEX_JS } = {}) {
  const target = normalizeTarget(rawTarget);
  const { hooksPath } = defaultHarnessPaths(target, homeDir);
  if (!hooksPath) return { harness: target, path: null, content: null };
  const existing = readGuardHooks(hooksPath);
  const next = upsertGuardHook(existing, buildGuardCommand(nodeBin, indexJs, root));
  const content = isDeepStrictEqual(existing, next) ? null : JSON.stringify(next, null, 2) + '\n';
  return { harness: target, path: hooksPath, content };
}

// Remove only this vault's guard hook. Capture hooks and other vaults' guards stay.
function planGuardRemoval(rawTarget, root, { homeDir } = {}) {
  const target = normalizeTarget(rawTarget);
  const { hooksPath } = defaultHarnessPaths(target, homeDir);
  // A hooks file that never mentions the guard is not ours to parse or complain about.
  if (!hooksPath || !mentionsGuard(hooksPath)) return null;
  const rootArg = ` guard hook --root ${shellQuote(root)}`;
  const res = removeHooksJson(
    readGuardHooks(hooksPath),
    command => isZeroSystemGuardCommand(command) && command.endsWith(rootArg),
  );
  return res.changed ? { harness: target, path: hooksPath, content: JSON.stringify(res.data, null, 2) + '\n' } : null;
}

function writeGuardPlan(plan) {
  return atomicWriteExternal(plan.path, plan.content, '00system-coding');
}

function connectHarness(rawTarget, options = {}) {
  const target = normalizeTarget(rawTarget);
  const { root, strictPerms } = openRoot(options.root, true);
  const synth = checked(slug, options.synth || resolveDefaultSynth(root, strictPerms), 'Invalid synth/caller name.');
  const nodeBin = options.nodeBin || process.execPath;
  const indexJs = options.indexJs || INDEX_JS;
  const noHooks = Boolean(options.noHooks);
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);
  const paths = { ...defaultHarnessPaths(target), ...(options.paths || {}) };

  const mcpArgs = ['--no-warnings=ExperimentalWarning', indexJs, 'memory', 'stdio', '--root', root, '--caller', synth];
  const captureHarness = target === 'codex' ? 'codex' : target === 'claude' ? 'claude-code' : 't3-antigravity';
  const hookCommand = buildCaptureCommand(nodeBin, indexJs, root, captureHarness, synth);

  // `guardHook` unset means "follow this vault's coding setting". Connect never removes this
  // vault's guard, but it does retire guards left by a vault the tool no longer points at.
  const guardWanted = options.guardHook ?? Boolean(codingSettings(root)?.enabled);

  // Stage & validate ALL file mutations in memory BEFORE writing any file to disk.
  const plannedWrites = [];
  if (target === 'codex') {
    const existingToml = fs.existsSync(paths.configPath) ? fs.readFileSync(paths.configPath, 'utf8') : '';
    const nextToml = upsertCodexToml(existingToml, nodeBin, mcpArgs, force);
    plannedWrites.push({ path: paths.configPath, content: nextToml });
  } else {
    const existingJson = readJsonOrEmpty(paths.configPath);
    const nextJson = upsertJsonMcp(existingJson, nodeBin, mcpArgs, force);
    plannedWrites.push({ path: paths.configPath, content: JSON.stringify(nextJson, null, 2) + '\n' });
  }

  const hasGuard = Boolean(paths.hooksPath) && mentionsGuard(paths.hooksPath);
  if (paths.hooksPath && (!noHooks || guardWanted || hasGuard)) {
    let nextHooks = guardWanted || hasGuard ? readGuardHooks(paths.hooksPath) : readJsonOrEmpty(paths.hooksPath);
    let changed = false;
    if (!noHooks) {
      nextHooks = upsertHooksJson(nextHooks, hookCommand);
      changed = true;
    }
    if (guardWanted) {
      nextHooks = upsertGuardHook(nextHooks, buildGuardCommand(nodeBin, indexJs, root));
      changed = true;
    } else if (hasGuard) {
      const ownRoot = ` guard hook --root ${shellQuote(root)}`;
      const stale = removeHooksJson(
        nextHooks,
        command => isZeroSystemGuardCommand(command) && !command.endsWith(ownRoot),
      );
      nextHooks = stale.data;
      changed ||= stale.changed;
    }
    if (changed) plannedWrites.push({ path: paths.hooksPath, content: JSON.stringify(nextHooks, null, 2) + '\n' });
  }

  const regInfo = dryRun ? { synth, registered_new: false } : ensureSynthRegistered(root, synth, strictPerms);
  const backups = [];
  const modified = plannedWrites.map(w => w.path);

  if (!dryRun) {
    for (const write of plannedWrites) {
      const bak = atomicWriteExternal(write.path, write.content, '00system-connect');
      if (bak) backups.push(bak);
    }
  }

  const hooksEnabled = !noHooks && Boolean(paths.hooksPath);
  const hooksState = !paths.hooksPath
    ? 'unavailable'
    : (hooksEnabled ? 'installed' : (hasOwnedHooks(paths.hooksPath) ? 'unchanged' : 'off'));

  return {
    state: dryRun ? 'dry_run' : 'connected',
    harness: target,
    root,
    caller: synth,
    registered_new: regInfo.registered_new,
    node: nodeBin,
    hooks_enabled: hooksEnabled,
    hooks_state: hooksState,
    ...guardHookReport(target, guardWanted),
    modified,
    backups,
  };
}

function disconnectHarness(rawTarget, options = {}) {
  const target = normalizeTarget(rawTarget);
  const dryRun = Boolean(options.dryRun);
  const paths = { ...defaultHarnessPaths(target), ...(options.paths || {}) };

  // Validate ALL edits in memory before writing either file.
  const plannedWrites = [];
  if (target === 'codex') {
    if (fs.existsSync(paths.configPath)) {
      const res = removeCodexToml(fs.readFileSync(paths.configPath, 'utf8'));
      if (res.changed) plannedWrites.push({ path: paths.configPath, content: res.content });
    }
  } else if (fs.existsSync(paths.configPath)) {
    const res = removeJsonMcp(readJsonOrEmpty(paths.configPath));
    if (res.changed) plannedWrites.push({ path: paths.configPath, content: JSON.stringify(res.data, null, 2) + '\n' });
  }

  if (paths.hooksPath && fs.existsSync(paths.hooksPath)) {
    const res = removeHooksJson(readJsonOrEmpty(paths.hooksPath));
    if (res.changed) {
      // Rewriting a linked file would swap the link for a copy and leave the guard in its target.
      if (mentionsGuard(paths.hooksPath)) readGuardHooks(paths.hooksPath);
      plannedWrites.push({ path: paths.hooksPath, content: JSON.stringify(res.data, null, 2) + '\n' });
    }
  }

  const backups = [];
  const modified = plannedWrites.map(w => w.path);
  if (!dryRun) {
    for (const write of plannedWrites) {
      const bak = atomicWriteExternal(write.path, write.content, '00system-disconnect');
      if (bak) backups.push(bak);
    }
  }

  return {
    state: dryRun ? 'dry_run' : (modified.length ? 'disconnected' : 'not_connected'),
    harness: target,
    modified,
    backups,
  };
}

module.exports = {
  normalizeTarget,
  defaultHarnessPaths,
  isZeroSystemServer,
  connectHarness,
  disconnectHarness,
  guardHookReport,
  planGuardHook,
  planGuardRemoval,
  writeGuardPlan,
  upsertCodexToml,
  removeCodexToml,
  scanTomlSections,
};
