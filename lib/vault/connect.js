'use strict';

const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { isDeepStrictEqual } = require('node:util');
const { randomUUID } = require('node:crypto');
const { spawnSync } = require('node:child_process');
const TOML = require('smol-toml');
const { VaultError, slug, checked, hash } = require('./schema');
const { openRoot, ensureDir, publish, owned, readFile } = require('./files');
const { policyAt, updateRegistrations } = require('./review');
const {
  renameWithRetry,
  isPlainWindowsWord,
  hasUnsafeWindowsQuoting,
  windowsShellArg,
} = require('../platform');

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

function defaultHarnessPaths(target) {
  const home = os.homedir();
  if (target === 'codex') {
    return {
      configPath: path.join(home, '.codex', 'config.toml'),
      hooksPath: path.join(home, '.codex', 'hooks.json'),
    };
  }
  if (target === 'claude') {
    return {
      configPath: path.join(home, '.claude.json'),
      hooksPath: path.join(home, '.claude', 'settings.json'),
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
    renameWithRetry(staged, filePath);
  } finally {
    fs.rmSync(staged, { force: true });
  }
  return backupPath;
}

function isZeroSystemServer(entry) {
  if (!entry || typeof entry !== 'object' || Array.isArray(entry)) return false;
  if (typeof entry.command !== 'string' || !entry.command.trim()) return false;
  const args = Array.isArray(entry.args) ? entry.args.filter(a => typeof a === 'string') : [];
  const cmdBase = path.win32.basename(entry.command).toLowerCase(); // splits on both / and \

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

function isSupportedNode(nodeBin) {
  const probe = spawnSync(nodeBin, [INDEX_JS, '--version'], { encoding: 'utf8', timeout: 10_000, windowsHide: true });
  return !probe.error && probe.status === 0;
}

function findNodeOnPath() {
  for (const dir of (process.env.PATH || '').split(path.delimiter)) {
    if (!dir || !path.isAbsolute(dir)) continue;
    const candidate = path.join(dir, 'node.exe');
    if (fs.statSync(candidate, { throwIfNoEntry: false })?.isFile()) return candidate;
  }
  return null;
}

// Codex on Windows runs a hook string through PowerShell, or cmd.exe when PowerShell is missing.
// PowerShell will not run a quoted program path without `&`, which cmd.exe rejects, so the
// program must be a plain word. Node's default folder has a space, so that word is then `node`.
function buildWindowsCodexCommand(nodeBin, args, options = {}) {
  let program = nodeBin;
  if (!isPlainWindowsWord(nodeBin)) {
    const found = (options.findNode || findNodeOnPath)();
    if (!found || !(options.isSupportedNode || isSupportedNode)(found)) {
      throw new VaultError('Codex capture on Windows needs a supported `node` on PATH. Reinstall Node.js with "Add to PATH" selected, then retry.');
    }
    program = 'node';
  }
  for (const arg of args) {
    if (hasUnsafeWindowsQuoting(arg)) {
      throw new VaultError(`Codex capture on Windows cannot use a path containing a quote, %, $ or backtick: ${arg}. Move it, or connect without --capture.`);
    }
  }
  return [program, ...args.map(windowsShellArg)].join(' ');
}

function buildCaptureHook(target, { nodeBin, indexJs, root, harness, synth, platform, findNode, isSupportedNode }) {
  if (platform !== 'win32') return { command: buildCaptureCommand(nodeBin, indexJs, root, harness, synth) };
  const args = [
    '--no-warnings=ExperimentalWarning', indexJs, 'memory', 'capture', '--hook',
    '--root', root, '--harness', harness, '--caller', synth,
  ];
  // Claude Code starts `command` directly, with no shell, when `args` is present.
  if (target === 'claude') return { command: nodeBin, args };
  return { command: buildWindowsCodexCommand(nodeBin, args, { findNode, isSupportedNode }) };
}

function isZeroSystemHook(hook) {
  if (typeof hook?.command !== 'string') return false;
  const args = Array.isArray(hook.args) ? hook.args.filter(arg => typeof arg === 'string') : [];
  return isZeroSystemHookCommand([hook.command, ...args].join(' '));
}

function isZeroSystemHookCommand(command) {
  return command.includes('memory capture') && (command.includes(HOOK_MARKER) || command.includes('index.js'));
}

function ensureSynthRegistered(root, synthName, strictPerms, { readOnly = false } = {}) {
  const synth = checked(slug, synthName, 'Invalid synth/caller name.');
  const runtime = path.join(root, '.00system');
  const changed = updateRegistrations(root, strictPerms, policy => {
    const existing = policy.callers.find(c => c.name === synth);
    if (existing?.revoked) {
      throw new VaultError(`Caller '${synth}' is revoked in crew/registrations.json.`);
    }
    if (readOnly && existing && (existing.writer || existing.hook ||
        existing.scopes.length !== 2 || !existing.scopes.includes('atlas') || !existing.scopes.includes('sources'))) {
      throw new VaultError(`Caller '${synth}' is already registered with different permissions.`);
    }
    const synthDirRel = `crew/${synth}`;
    ensureDir(root, synthDirRel, strictPerms);
    const pins = {};
    for (const [field, file] of [['soul', 'soul.md'], ['voice', 'voice.md']]) {
      const target = path.join(root, synthDirRel, file);
      if (!owned(target, 'file', strictPerms)) {
        const tplPath = path.join(TEMPLATES_DIR, file);
        const fallback = `# ${synth} ${field}\n\nClear, direct, honest.\n`;
        const content = fs.existsSync(tplPath) ? fs.readFileSync(tplPath, 'utf8') : fallback;
        publish(runtime, target, content, false);
      }
      if (readOnly && strictPerms && !existing) pins[field] = hash(readFile(target, 16_384, strictPerms));
    }

    if (existing) return false;
    const caller = { name: synth, synth, worker: false, scopes: ['atlas', 'sources'], ...pins };
    if (!readOnly) {
      caller.writer = {
        state: 'active',
        channel: 'model',
        author: { id: synth, role: 'assistant' },
        authority: 'assistant_report',
      };
    }
    policy.callers.push(caller);
    return true;
  });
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
function stripOwnedHooksFromGroups(groups) {
  let changed = false;
  const result = [];
  for (const group of groups) {
    if (!group || !Array.isArray(group.hooks)) {
      result.push(group);
      continue;
    }
    const keptHooks = group.hooks.filter(h => !isZeroSystemHook(h));
    if (keptHooks.length !== group.hooks.length) changed = true;
    if (keptHooks.length > 0) {
      result.push({ ...group, hooks: keptHooks });
    }
  }
  return { changed, groups: result };
}

function upsertHooksJson(existingObj, hook) {
  const next = existingObj && typeof existingObj === 'object' ? JSON.parse(JSON.stringify(existingObj)) : {};
  if (!next.hooks || typeof next.hooks !== 'object') next.hooks = {};
  for (const eventName of ['UserPromptSubmit', 'Stop']) {
    const existingGroups = Array.isArray(next.hooks[eventName]) ? next.hooks[eventName] : [];
    const cleaned = stripOwnedHooksFromGroups(existingGroups).groups;
    cleaned.push({ hooks: [{ type: 'command', ...hook, timeout: 10 }] });
    next.hooks[eventName] = cleaned;
  }
  return next;
}

function removeHooksJson(existingObj) {
  if (!existingObj || typeof existingObj !== 'object' || !existingObj.hooks) {
    return { changed: false, data: existingObj };
  }
  const next = JSON.parse(JSON.stringify(existingObj));
  let changed = false;
  for (const eventName of Object.keys(next.hooks)) {
    if (!Array.isArray(next.hooks[eventName])) continue;
    const res = stripOwnedHooksFromGroups(next.hooks[eventName]);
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

function readJsonOrEmpty(filePath) {
  if (!fs.existsSync(filePath)) return {};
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
        if (group.hooks.some(h => isZeroSystemHook(h))) return true;
      }
    }
  } catch {
    return false;
  }
  return false;
}

function connectHarness(rawTarget, options = {}) {
  const target = normalizeTarget(rawTarget);
  const { root, strictPerms } = openRoot(options.root, true);
  const synth = checked(slug, options.synth || resolveDefaultSynth(root, strictPerms), 'Invalid synth/caller name.');
  const nodeBin = options.nodeBin || process.execPath;
  const indexJs = options.indexJs || INDEX_JS;
  const removeHooks = Boolean(options.removeHooks);
  const noHooks = removeHooks || Boolean(options.noHooks);
  const dryRun = Boolean(options.dryRun);
  const force = Boolean(options.force);
  const paths = { ...defaultHarnessPaths(target), ...(options.paths || {}) };

  const mcpArgs = ['--no-warnings=ExperimentalWarning', indexJs, 'memory', 'stdio', '--root', root, '--caller', synth];
  const captureHarness = target === 'codex' ? 'codex' : target === 'claude' ? 'claude-code' : 't3-antigravity';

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

  if (!noHooks && paths.hooksPath) {
    const existingHooks = readJsonOrEmpty(paths.hooksPath);
    const nextHooks = upsertHooksJson(existingHooks, buildCaptureHook(target, {
      nodeBin, indexJs, root, harness: captureHarness, synth,
      platform: options.platform || process.platform,
      findNode: options.findNode,
      isSupportedNode: options.isSupportedNode,
    }));
    plannedWrites.push({ path: paths.hooksPath, content: JSON.stringify(nextHooks, null, 2) + '\n' });
  }

  // noHooks leaves existing hooks alone. removeHooks is an explicit "stop saving", written first.
  if (removeHooks && paths.hooksPath && fs.existsSync(paths.hooksPath)) {
    const res = removeHooksJson(readJsonOrEmpty(paths.hooksPath));
    if (res.changed) plannedWrites.unshift({ path: paths.hooksPath, content: JSON.stringify(res.data, null, 2) + '\n' });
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
    ...(target === 'codex' && hooksEnabled
      ? { next_step: 'Codex runs new or changed hooks only after you approve them: type /hooks in Codex, or open Settings > Hooks in its desktop app.' }
      : {}),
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
    if (res.changed) plannedWrites.push({ path: paths.hooksPath, content: JSON.stringify(res.data, null, 2) + '\n' });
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
  ensureSynthRegistered,
  normalizeTarget,
  defaultHarnessPaths,
  hasOwnedHooks,
  isZeroSystemServer,
  connectHarness,
  disconnectHarness,
  upsertCodexToml,
  removeCodexToml,
  scanTomlSections,
};
