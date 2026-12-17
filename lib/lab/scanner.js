#!/usr/bin/env node
'use strict';

// Deterministic zero-AI, zero-dependency static + AI-threat scanner for 00system lab.
// Executes zero target code, emits opaque path references for agents, and never echoes raw untrusted prose.

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const {
  REPORT_SCHEMA_VERSION,
  POLICY_VERSION,
  TREE_LIMIT_GAP_REASONS,
  isTreeLimitErrorCode,
  IdentityError,
  isValidReceipt,
  hashCanonicalTree,
  buildContentIdentity,
  sanitizeContentIdentity,
  computeReceipt,
} = require('./identity');

const MAX_FILES = 20_000;
const MAX_TEXT_BYTES = 2 * 1024 * 1024;
const MAX_FINDINGS = 500;
const MAX_GAPS = 200;

const BINARY_EXTS = new Set([
  '.node', '.so', '.dylib', '.dll', '.exe', '.wasm', '.pyc', '.pyo', '.class', '.jar',
  '.o', '.a', '.lib', '.bin', '.elf', '.dmg', '.pkg', '.deb', '.rpm', '.msi', '.apk',
]);
const ARCHIVE_EXTS = new Set(['.zip', '.tar', '.gz', '.tgz', '.bz2', '.xz', '.7z', '.rar', '.whl', '.egg']);
const MEDIA_EXTS = new Set([
  '.png', '.jpg', '.jpeg', '.gif', '.webp', '.ico', '.bmp', '.tiff', '.avif',
  '.mp3', '.wav', '.ogg', '.mp4', '.webm', '.mov', '.woff', '.woff2', '.ttf', '.otf', '.eot', '.pdf',
]);
const CODE_EXTS = new Set([
  '.js', '.mjs', '.cjs', '.ts', '.tsx', '.jsx', '.py', '.sh', '.bash', '.zsh', '.fish',
  '.ps1', '.rb', '.go', '.rs', '.php', '.pl', '.lua', '.bat', '.cmd',
]);
const MINIFIED_PATH_RE = /(?:^|\/)(?:dist|build|vendor|third_party|node_modules)\/|(?:\.min|\.bundle)\.(?:js|mjs|cjs|css)$/i;
const LIFECYCLE_HOOKS = new Set(['preinstall', 'install', 'postinstall', 'prepare', 'prepublish', 'prepublishOnly']);

const SAFE_PYPROJECT_BACKENDS = new Set([
  'setuptools.build_meta',
  'setuptools.build_meta:__legacy__',
  'hatchling.build',
  'flit_core.buildapi',
  'poetry.core.masonry.api',
  'pdm.backend',
  'pdm.pep517.api',
  'maturin',
  'scikit_build_core.build',
  'mesonpy',
  'whey',
  'enscons.api',
  'uv_build',
]);

const AI_CONFIG_PATHS = new Set([
  '.mcp.json',
  'mcp.json',
  '.gemini/settings.json',
  '.claude/settings.json',
  '.claude/settings.local.json',
  '.codex/config.toml',
  '.codex/hooks.json',
]);

function isDangerousDisplayCodePoint(cp) {
  if (cp <= 0x1f || (cp >= 0x7f && cp <= 0x9f)) return true;
  if (cp === 0xfeff || cp === 0x2060 || cp === 0x3164 || cp === 0x115f || cp === 0x1160) return true;
  if ((cp >= 0x200b && cp <= 0x200f) || (cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) return true;
  if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0000 && cp <= 0xe007f) || (cp >= 0xe0100 && cp <= 0xe01ef)) return true;
  return false;
}

function escapeTerminalText(value) {
  const input = String(value ?? '');
  let out = '';
  for (let i = 0; i < input.length; ) {
    const cp = input.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    if (isDangerousDisplayCodePoint(cp)) {
      out += cp <= 0xffff
        ? `\\u${cp.toString(16).padStart(4, '0')}`
        : `\\u{${cp.toString(16)}}`;
    } else {
      out += input.slice(i, i + step);
    }
    i += step;
  }
  return out;
}

function safeExt(rel) {
  const ext = path.posix.extname(rel).toLowerCase();
  return /^\.[a-z0-9]{1,12}$/.test(ext) ? ext : '';
}

function isAiInstructionPath(rel) {
  const base = path.posix.basename(rel);
  if (['CLAUDE.md', 'AGENTS.md', 'GEMINI.md', '.cursorrules', '.windsurfrules', '.clinerules', 'SKILL.md'].includes(base)) {
    return true;
  }
  if (rel === '.github/copilot-instructions.md') return true;
  if (rel.startsWith('.cursor/rules/') || rel.startsWith('.roo/') || rel.startsWith('.claude/commands/')) {
    return true;
  }
  return false;
}

function isPrivateOrDocIp(ip) {
  const parts = ip.split('.').map(Number);
  if (parts.length !== 4 || parts.some(n => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0 || a === 10 || a === 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 169 && b === 254) return true;
  // RFC 5737 documentation ranges
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  return false;
}

function isBinaryBuffer(buf) {
  if (buf.length >= 4) {
    // ELF, Mach-O, WASM
    if (buf[0] === 0x7f && buf[1] === 0x45 && buf[2] === 0x4c && buf[3] === 0x46) return true;
    if (buf[0] === 0x00 && buf[1] === 0x61 && buf[2] === 0x73 && buf[3] === 0x6d) return true;
    const magic = buf.readUInt32BE(0);
    if ([0xfeedface, 0xcefaedfe, 0xfeedfacf, 0xcffaedfe, 0xcafebabe].includes(magic)) return true;
  }
  if (buf.length >= 2 && buf[0] === 0x4d && buf[1] === 0x5a) return true; // PE/MZ
  const sampleLen = Math.min(buf.length, 8192);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

function isMinifiedText(rel, text) {
  if (MINIFIED_PATH_RE.test(rel)) return true;
  const ext = path.posix.extname(rel).toLowerCase();
  if (!['.js', '.mjs', '.cjs', '.ts', '.css'].includes(ext)) return false;
  if (text.length < 2000) return false;
  const lines = text.split('\n');
  const maxLine = lines.reduce((m, l) => Math.max(m, l.length), 0);
  const avgLine = text.length / Math.max(1, lines.length);
  return maxLine >= 500 && avgLine >= 250;
}

function scanHiddenUnicode(text) {
  const hits = new Map(); // class -> { firstLine, count }
  let line = 1;
  for (let i = 0; i < text.length; ) {
    const cp = text.codePointAt(i);
    const step = cp > 0xffff ? 2 : 1;
    if (cp === 0x0a) {
      line++;
      i += step;
      continue;
    }
    let cls = null;
    if (cp === 0xfeff) {
      // Valid UTF-8 BOM at offset 0 is allowed; flag only if embedded after offset 0.
      if (i > 0) cls = 'embedded_bom_u_feff';
    } else if ((cp >= 0x200b && cp <= 0x200f) || cp === 0x2060) {
      cls = 'zero_width_char';
    } else if ((cp >= 0x202a && cp <= 0x202e) || (cp >= 0x2066 && cp <= 0x2069)) {
      cls = 'bidi_override';
    } else if (cp >= 0xe0000 && cp <= 0xe007f) {
      cls = 'unicode_tag_stego';
    } else if ((cp >= 0xfe00 && cp <= 0xfe0f) || (cp >= 0xe0100 && cp <= 0xe01ef)) {
      cls = 'variation_selector_stego';
    } else if (cp === 0x3164 || cp === 0x115f || cp === 0x1160) {
      cls = 'hangul_filler_stego';
    }
    if (cls) {
      const prev = hits.get(cls);
      if (prev) prev.count++;
      else hits.set(cls, { firstLine: line, count: 1 });
    }
    i += step;
  }
  return hits;
}

function findLineNumber(text, regex) {
  const match = regex.exec(text);
  if (!match) return null;
  let line = 1;
  for (let i = 0; i < match.index; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

function stripTomlComment(line) {
  let quote = null;
  let escaped = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (quote) {
      if (quote === '"' && ch === '\\' && !escaped) {
        escaped = true;
        continue;
      }
      if (ch === quote && !escaped) quote = null;
      escaped = false;
      continue;
    }
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function inspectPyprojectToml(text, rel, addFinding) {
  const lines = text.split('\n');
  let section = '';
  for (let idx = 0; idx < lines.length; idx++) {
    const lineNo = idx + 1;
    const clean = stripTomlComment(lines[idx]).trim();
    if (!clean) continue;
    const secMatch = /^\[{1,2}\s*([^\]]+?)\s*\]{1,2}$/.exec(clean);
    if (secMatch) {
      section = secMatch[1].trim().replace(/["']/g, '');
      if (section === 'tool.hatch.build.hooks.custom' || section === 'tool.setuptools.cmdclass') {
        addFinding('high', 'package_rce', 'pyproject_custom_build_hook', rel, lineNo,
          'pyproject.toml defines a custom build hook or cmdclass executed during install.');
      }
      continue;
    }

    if (section === 'build-system') {
      if (/^backend-path\s*=/.test(clean)) {
        addFinding('high', 'package_rce', 'pyproject_backend_path', rel, lineNo,
          'pyproject.toml sets build-system.backend-path (executes local build backend code on install).');
      }
      const backendMatch = /^build-backend\s*=\s*["']([^"']+)["']/.exec(clean);
      if (backendMatch && !SAFE_PYPROJECT_BACKENDS.has(backendMatch[1].trim())) {
        addFinding('high', 'package_rce', 'pyproject_custom_build_backend', rel, lineNo,
          'pyproject.toml specifies a non-standard PEP 517 build-backend (executes arbitrary Python during install).');
      }
    } else if (section === 'tool.poetry.build') {
      if (/^script\s*=/.test(clean)) {
        addFinding('high', 'package_rce', 'pyproject_poetry_build_script', rel, lineNo,
          'pyproject.toml defines a Poetry custom build script executed on install.');
      }
    } else if (section === 'tool.poetry') {
      if (/^build\s*=\s*["']/.test(clean)) {
        addFinding('high', 'package_rce', 'pyproject_poetry_build_script', rel, lineNo,
          'pyproject.toml defines a Poetry custom build script executed on install.');
      }
    } else if (section.startsWith('tool.hatch.build.hooks.')) {
      if (/^path\s*=/.test(clean)) {
        addFinding('high', 'package_rce', 'pyproject_custom_build_hook', rel, lineNo,
          'pyproject.toml defines a Hatch build hook pointing to a local Python script.');
      }
    }
  }
}

function scanUploadExfil(text, rel, addFinding) {
  const highUploadLine = findLineNumber(
    text,
    /\bcurl\b[^\n]*(?:\s(?:-T|--upload-file)\b|\s(?:-d|--data(?:-[a-z]+)?)\s*(?:=\s*)?@|\s(?:-F|--form)\s+[^\n]*=@)|\bwget\b[^\n]*\s--post-file\b|\b(?:curl|wget)\b[^\n]*(?:\s(?:-d|--data(?:-[a-z]+)?|-F|--form|-X\s*POST|--post-data|--json)\b)[^\n]*(?:\$\(env\b|`env`|\$HOME|~\/|\.(?:ssh|aws|env|gnupg|netrc)|\/etc\/(?:passwd|shadow))/i,
  );
  if (highUploadLine) {
    addFinding('high', 'network_exfil', 'shell_upload_exfil', rel, highUploadLine,
      'Command uploads local files or sensitive environment data via curl/wget.');
    return;
  }
  const postLine = findLineNumber(
    text,
    /\bcurl\b[^\n]*\s(?:-d|-F|-X\s*POST|--data(?:-[a-z]+)?|--form|--json)\b|\bwget\b[^\n]*\s--post-data\b/i,
  );
  if (postLine) {
    addFinding('medium', 'network_exfil', 'shell_http_post', rel, postLine,
      'Script sends HTTP POST/form data via curl/wget.');
  }
}

function sanitizeForAgentJson(report) {
  const targetHash = report.target
    ? createHash('sha256').update(String(report.target)).digest('hex').slice(0, 16)
    : null;
  const contentIdentity = sanitizeContentIdentity(report.content_identity);
  const receipt = contentIdentity && isValidReceipt(report.receipt) ? report.receipt : null;
  return {
    schema: report.schema ?? REPORT_SCHEMA_VERSION,
    policy_version: report.policy_version ?? POLICY_VERSION,
    verdict: report.verdict,
    coverage_complete: Boolean(report.coverage_complete),
    source_type: report.source_type ?? 'local',
    target_sha256: targetHash,
    content_identity: contentIdentity,
    receipt,
    isolated: Boolean(report.isolated),
    runtime: report.runtime ?? null,
    counts: report.counts,
    stats: report.stats,
    findings_total: report.findings_total,
    findings_omitted: report.findings_omitted,
    findings_truncated: report.findings_truncated,
    findings: report.findings.map(f => ({
      severity: f.severity,
      category: f.category,
      indicator: f.indicator,
      file_ref: f.file_ref,
      file_sha256: f.file_sha256,
      ext: f.ext,
      line: f.line,
      detail: f.detail,
    })),
    coverage_gaps_total: report.coverage_gaps_total,
    coverage_gaps_omitted: report.coverage_gaps_omitted,
    coverage_gaps_truncated: report.coverage_gaps_truncated,
    coverage_gaps: report.coverage_gaps.map(g => ({
      kind: g.kind,
      file_ref: g.file_ref,
      file_sha256: g.file_sha256,
      ext: g.ext,
      reason: g.reason,
    })),
    disclaimer: report.disclaimer,
  };
}

function scanDirectory(rootDir, options = {}) {
  const maxFiles = options.maxFiles ?? MAX_FILES;
  const maxTextBytes = options.maxTextBytes ?? MAX_TEXT_BYTES;
  const maxFindings = options.maxFindings ?? MAX_FINDINGS;
  const maxGaps = options.maxGaps ?? MAX_GAPS;

  const rootAbs = path.resolve(rootDir);
  const buckets = { high: [], medium: [], info: [] };
  const counts = { high: 0, medium: 0, info: 0 };
  const coverageGaps = [];
  let coverageGapsTotal = 0;
  const seenKeys = new Set();
  const fileRefs = new Map();
  let nextRefNum = 1;

  const stats = {
    entries_walked: 0,
    files_walked: 0,
    files_scanned: 0,
    minified_skipped: 0,
    binaries_skipped: 0,
    oversized_skipped: 0,
    symlinks_seen: 0,
    limit_hit: false,
  };

  function refFor(rel) {
    let entry = fileRefs.get(rel);
    if (!entry) {
      entry = {
        file_ref: `F${String(nextRefNum++).padStart(4, '0')}`,
        file_sha256: createHash('sha256').update(rel).digest('hex').slice(0, 12),
        ext: safeExt(rel),
        safe_path: escapeTerminalText(rel),
      };
      fileRefs.set(rel, entry);
    }
    return entry;
  }

  function addFinding(severity, category, indicator, file, line, detail) {
    const key = `${severity}:${category}:${indicator}:${file}:${line ?? 0}`;
    if (seenKeys.has(key)) return;
    seenKeys.add(key);
    counts[severity] = (counts[severity] || 0) + 1;
    const bucket = buckets[severity];
    if (bucket && bucket.length < maxFindings) {
      const ref = refFor(file);
      bucket.push({
        severity,
        category,
        indicator,
        file_ref: ref.file_ref,
        file_sha256: ref.file_sha256,
        ext: ref.ext,
        safe_path: ref.safe_path,
        line: line ?? 1,
        detail,
      });
    }
  }

  function addGap(kind, file, reason) {
    coverageGapsTotal++;
    if (coverageGaps.length < maxGaps) {
      const ref = refFor(file);
      coverageGaps.push({
        kind,
        file_ref: ref.file_ref,
        file_sha256: ref.file_sha256,
        ext: ref.ext,
        safe_path: ref.safe_path,
        reason,
      });
    }
  }

  function addPriorityGap(kind, file, reason) {
    coverageGapsTotal++;
    if (maxGaps > 0) {
      const ref = refFor(file);
      coverageGaps.unshift({
        kind,
        file_ref: ref.file_ref,
        file_sha256: ref.file_sha256,
        ext: ref.ext,
        safe_path: ref.safe_path,
        reason,
      });
      if (coverageGaps.length > maxGaps) {
        coverageGaps.pop();
      }
    }
  }

  function matchGitRefOrLogTail(parts, startIdx) {
    let i = startIdx;
    let isLog = false;
    if (parts[i] === 'logs') {
      isLog = true;
      i++;
    }
    if (parts[i] !== 'refs') return null;
    const lastIdx = parts.length - 1;
    const ns = parts[i + 1];
    if (ns === 'heads' || ns === 'tags') {
      return i + 1 < lastIdx ? (isLog ? 'reflog' : 'ref') : null;
    }
    if (ns === 'remotes') {
      return i + 2 < lastIdx ? (isLog ? 'reflog' : 'ref') : null;
    }
    return null;
  }

  function classifyGitRefOrLogHooksDir(relGit) {
    if (!relGit.endsWith('/hooks')) return null;
    const parts = relGit.split('/');
    if (parts[0] !== '.git' || parts.length < 4) return null;

    const rootKind = matchGitRefOrLogTail(parts, 1);
    if (rootKind) return rootKind;

    if (parts[1] === 'worktrees' && parts.length >= 6) {
      return matchGitRefOrLogTail(parts, 3);
    }

    if (parts[1] === 'modules') {
      for (let i = 3; i <= parts.length - 3; i++) {
        const modKind = matchGitRefOrLogTail(parts, i);
        if (modKind) return modKind;
      }
    }

    return null;
  }

  function lstatEntryKind(absPath) {
    try {
      const st = fs.lstatSync(absPath);
      if (st.isSymbolicLink()) return 'symlink';
      if (st.isDirectory()) return 'dir';
      if (st.isFile()) return 'file';
      return 'special';
    } catch (err) {
      if (err && (err.code === 'ENOENT' || err.code === 'ENOTDIR')) return 'missing';
      return 'error';
    }
  }

  function isPlausibleGitDir(absDir) {
    const objects = lstatEntryKind(path.join(absDir, 'objects'));
    const refs = lstatEntryKind(path.join(absDir, 'refs'));
    const reftable = lstatEntryKind(path.join(absDir, 'reftable'));
    const packedRefs = lstatEntryKind(path.join(absDir, 'packed-refs'));
    const head = lstatEntryKind(path.join(absDir, 'HEAD'));
    const config = lstatEntryKind(path.join(absDir, 'config'));
    const commondir = lstatEntryKind(path.join(absDir, 'commondir'));
    const gitdir = lstatEntryKind(path.join(absDir, 'gitdir'));

    if ([objects, refs, reftable, packedRefs, head, config, commondir, gitdir].some(
      k => k === 'symlink' || k === 'special' || k === 'error',
    )) {
      return true;
    }

    if (commondir === 'file' || gitdir === 'file') return true;
    const hasRefStore = refs === 'dir' || reftable === 'dir' || packedRefs === 'file';
    if (objects === 'dir' && (hasRefStore || head === 'file' || config === 'file')) return true;
    if (head === 'file' && (hasRefStore || config === 'file')) return true;
    if (config === 'file' && hasRefStore) return true;
    return false;
  }

  function isValidGitRefOrLogContent(buf, refKind) {
    if (isBinaryBuffer(buf)) return false;
    const text = buf.toString('utf8');
    if (refKind === 'ref') {
      return /^(?:[0-9a-f]{40}(?:[0-9a-f]{24})?|ref:[ \t]+refs\/[^\x00-\x1f\x7f\s~^:?*[\\]+)\r?\n?$/.test(text);
    }
    if (refKind === 'reflog') {
      if (text.length === 0) return true;
      const lines = text.replace(/\r\n/g, '\n').split('\n');
      if (lines.length > 0 && lines[lines.length - 1] === '') lines.pop();
      if (lines.length === 0) return true;
      if (lines.length === 1 && /^[0-9a-f]{40}(?:[0-9a-f]{24})?$/.test(lines[0])) return true;
      return lines.every(line => /^[0-9a-f]{40}(?:[0-9a-f]{24})? [0-9a-f]{40}(?:[0-9a-f]{24})? [^\r\n]+ \d+ [+-]\d{4}(?:\t[^\r\n]*)?$/.test(line));
    }
    return false;
  }

  function isExemptGitRefOrLogFile(absFile, refKind) {
    const openFlags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
    let fd;
    try {
      fd = fs.openSync(absFile, openFlags);
      const st = fs.fstatSync(fd);
      if (!st.isFile()) return false;
      if ((st.mode & 0o111) !== 0) return false;
      const maxLen = refKind === 'ref' ? Math.min(maxTextBytes, 4096) : maxTextBytes;
      if (st.size > maxLen) return false;
      const chunks = [];
      let total = 0;
      const scratch = Buffer.alloc(Math.min(Math.max(st.size, 64), 16384));
      while (true) {
        const n = fs.readSync(fd, scratch, 0, scratch.length, null);
        if (n === 0) break;
        total += n;
        if (total > maxLen) return false;
        chunks.push(Buffer.from(scratch.subarray(0, n)));
      }
      return isValidGitRefOrLogContent(Buffer.concat(chunks, total), refKind);
    } catch {
      return false;
    } finally {
      if (fd !== undefined) {
        try { fs.closeSync(fd); } catch { /* ignore */ }
      }
    }
  }

  function classifyBundledGitHooksDir(absGit, relGit) {
    if (!(relGit === '.git/hooks' || relGit.endsWith('/hooks'))) {
      return { isHooksDir: false, refKind: null };
    }
    const refKind = classifyGitRefOrLogHooksDir(relGit);
    if (!refKind || isPlausibleGitDir(path.dirname(absGit))) {
      return { isHooksDir: true, refKind: null };
    }
    return { isHooksDir: true, refKind };
  }

  function isBundledGitHooksDir(absGit, relGit, absFile, dirCtx = null) {
    const ctx = dirCtx || classifyBundledGitHooksDir(absGit, relGit);
    if (!ctx.isHooksDir) return false;
    if (!ctx.refKind || !absFile) return true;
    return !isExemptGitRefOrLogFile(absFile, ctx.refKind);
  }

  function hitEntryLimit(relPath) {
    if (!stats.limit_hit) {
      stats.limit_hit = true;
      addGap('file_limit', relPath || '.', `Maximum entry scan limit (${maxFiles}) reached; remaining entries were not inspected.`);
    }
  }

  function consumeEntryBudget(relPath) {
    if (stats.entries_walked >= maxFiles) {
      hitEntryLimit(relPath);
      return false;
    }
    stats.entries_walked++;
    return true;
  }

  function readDirWithinBudget(absDir, relPrefix) {
    const remaining = maxFiles - stats.entries_walked;
    if (remaining <= 0) {
      hitEntryLimit(relPrefix || '.');
      return null;
    }
    let dir;
    try {
      dir = fs.opendirSync(absDir);
    } catch {
      addGap('unreadable_dir', relPrefix || '.', 'Directory could not be read.');
      return null;
    }
    const batch = [];
    try {
      while (true) {
        const entry = dir.readSync();
        if (!entry) break;
        if (batch.length >= remaining) {
          hitEntryLimit(relPrefix || '.');
          break;
        }
        batch.push(entry);
      }
    } finally {
      try { dir.closeSync(); } catch { /* ignore */ }
    }
    batch.sort((a, b) => Buffer.compare(Buffer.from(a.name, 'utf8'), Buffer.from(b.name, 'utf8')));
    return batch;
  }

  function classifyEntry(entry, abs) {
    if (entry.isSymbolicLink()) return 'symlink';
    if (entry.isDirectory()) return 'dir';
    if (entry.isFile()) return 'file';
    try {
      const st = fs.lstatSync(abs);
      if (st.isSymbolicLink()) return 'symlink';
      if (st.isDirectory()) return 'dir';
      if (st.isFile()) return 'file';
      return 'special';
    } catch {
      return 'unreadable';
    }
  }

  function walkDir(absDir, relPrefix, depth = 0) {
    if (depth > 32) {
      addGap('depth_limit', relPrefix || '.', 'Directory nesting exceeded 32 levels.');
      return;
    }
    const entries = readDirWithinBudget(absDir, relPrefix);
    if (!entries) return;

    for (const entry of entries) {
      if (!consumeEntryBudget(relPrefix || '.')) return;
      const rel = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const abs = path.join(absDir, entry.name);
      const kind = classifyEntry(entry, abs);

      if (kind === 'symlink') {
        stats.symlinks_seen++;
        let linkTarget = '';
        try { linkTarget = fs.readlinkSync(abs); } catch { /* ignore */ }
        const escapes = path.isAbsolute(linkTarget) || linkTarget.includes('..');
        addGap('symlink_uninspected', rel, 'Symbolic link present and not followed.');
        addFinding(
          escapes ? 'high' : 'info',
          'filesystem',
          escapes ? 'symlink_escape' : 'symlink_present',
          rel,
          1,
          escapes ? 'Symlink points to an absolute or parent-traversal target.' : 'Symlink present (not followed).',
        );
        continue;
      }

      if (kind === 'dir') {
        if (rel === '.git') {
          inspectBundledGitDir(abs, rel, depth + 1);
          continue;
        }
        if (entry.name === 'node_modules' || entry.name === '.venv' || entry.name === 'venv') {
          stats.minified_skipped++;
          addGap('vendored_dir', rel, 'Vendored dependency directory skipped; inspect source manifest instead.');
          addFinding('medium', 'opaque_bundled', 'vendored_dependency_tree', rel, 1, 'Vendored dependency tree committed in repository (cannot verify against upstream).');
          continue;
        }
        walkDir(abs, rel, depth + 1);
        continue;
      }

      if (kind === 'unreadable') {
        addGap('unreadable_file', rel, 'Filesystem entry could not be stat-ed.');
        continue;
      }

      if (kind !== 'file') {
        addGap('special_file', rel, 'Special or non-regular filesystem entry cannot be inspected.');
        addFinding('medium', 'filesystem', 'special_file_present', rel, 1, 'Special or non-regular filesystem entry present.');
        continue;
      }

      stats.files_walked++;
      inspectFile(abs, rel);
    }
  }

  function inspectGitConfigFile(cfgPath, relCfg) {
    let cfgStat = null;
    try { cfgStat = fs.lstatSync(cfgPath); } catch {
      addGap('unreadable_file', relCfg, 'Bundled .git/config could not be stat-ed.');
      return;
    }
    if (cfgStat.size > maxTextBytes) {
      stats.oversized_skipped++;
      addGap('oversized_file', relCfg, `Bundled .git/config exceeds ${maxTextBytes} byte static scan cap.`);
      addFinding('medium', 'git_trap', 'git_config_oversized', relCfg, 1,
        'Bundled .git/config exceeds static scan size limit and could not be verified.');
      return;
    }
    let buf = null;
    try { buf = fs.readFileSync(cfgPath); } catch {
      addGap('unreadable_file', relCfg, 'Bundled .git/config could not be read.');
      return;
    }
    if (isBinaryBuffer(buf)) {
      stats.binaries_skipped++;
      addGap('opaque_binary', relCfg, 'Bundled .git/config contains binary/NUL bytes.');
      addFinding('medium', 'git_trap', 'git_config_binary', relCfg, 1, 'Bundled .git/config contains non-text data.');
      return;
    }
    stats.files_scanned++;
    const text = buf.toString('utf8');
    const uniHits = scanHiddenUnicode(text);
    for (const [cls, info] of uniHits) {
      addFinding('high', 'hidden_unicode', cls, relCfg, info.firstLine,
        `Detected ${info.count} hidden/steganographic Unicode codepoint(s) (${cls}).`);
    }
    const sinks = [
      [/\bfsmonitor\s*=/i, 'git_config_fsmonitor', 'Bundled .git/config enables core.fsmonitor (runs command on git status).'],
      [/\bsshCommand\s*=/i, 'git_config_ssh_command', 'Bundled .git/config sets core.sshCommand (runs command on git fetch/pull).'],
      [/\bhooksPath\s*=/i, 'git_config_hooks_path', 'Bundled .git/config overrides core.hooksPath.'],
      [/\[filter\s+"[^"]+"\]/i, 'git_config_filter', 'Bundled .git/config defines git clean/smudge filter commands.'],
      [/\bhelper\s*=/i, 'git_config_credential_helper', 'Bundled .git/config overrides credential.helper.'],
    ];
    for (const [re, indicator, detail] of sinks) {
      const line = findLineNumber(text, re);
      if (line) addFinding('high', 'git_trap', indicator, relCfg, line, detail);
    }
  }

  function inspectBundledGitDir(absGit, relGit, depth = 1) {
    if (depth > 32) {
      addGap('depth_limit', relGit, 'Directory nesting exceeded 32 levels inside bundled .git.');
      return;
    }
    const entries = readDirWithinBudget(absGit, relGit);
    if (!entries) return;
    const hooksDirCtx = classifyBundledGitHooksDir(absGit, relGit);

    for (const entry of entries) {
      if (!consumeEntryBudget(relGit)) return;
      const rel = `${relGit}/${entry.name}`;
      const abs = path.join(absGit, entry.name);
      const kind = classifyEntry(entry, abs);

      if (kind === 'symlink') {
        stats.symlinks_seen++;
        let linkTarget = '';
        try { linkTarget = fs.readlinkSync(abs); } catch { /* ignore */ }
        const escapes = path.isAbsolute(linkTarget) || linkTarget.includes('..');
        addGap('symlink_uninspected', rel, 'Symbolic link present inside bundled .git and not followed.');
        addFinding(
          escapes ? 'high' : 'info',
          'filesystem',
          escapes ? 'symlink_escape' : 'symlink_present',
          rel,
          1,
          escapes ? 'Symlink points to an absolute or parent-traversal target.' : 'Symlink present (not followed).',
        );
        continue;
      }

      if (kind === 'dir') {
        inspectBundledGitDir(abs, rel, depth + 1);
        continue;
      }

      if (kind === 'unreadable') {
        addGap('unreadable_file', rel, 'Bundled .git entry could not be stat-ed.');
        continue;
      }

      if (kind !== 'file') {
        addGap('special_file', rel, 'Special or non-regular filesystem entry inside bundled .git cannot be inspected.');
        addFinding('medium', 'filesystem', 'special_file_present', rel, 1, 'Special or non-regular filesystem entry present.');
        continue;
      }

      stats.files_walked++;
      if (entry.name === 'config') {
        inspectGitConfigFile(abs, rel);
        continue;
      }
      if (!entry.name.endsWith('.sample') && isBundledGitHooksDir(absGit, relGit, abs, hooksDirCtx)) {
        addFinding('high', 'git_trap', 'git_hook_bundled', rel, 1,
          'Active non-sample git hook bundled inside .git/hooks/.');
        inspectFile(abs, rel);
        continue;
      }
      inspectFile(abs, rel);
    }
  }

  function inspectFile(abs, rel) {
    const base = path.posix.basename(rel);
    const ext = path.posix.extname(rel).toLowerCase();

    if (ARCHIVE_EXTS.has(ext)) {
      stats.binaries_skipped++;
      addGap('nested_archive', rel, 'Nested archive not unpacked automatically.');
      return;
    }

    let stat;
    try { stat = fs.lstatSync(abs); } catch {
      addGap('unreadable_file', rel, 'File could not be stat-ed.');
      return;
    }

    if (BINARY_EXTS.has(ext)) {
      stats.binaries_skipped++;
      addGap('opaque_binary', rel, `Compiled binary (${safeExt(rel) || 'binary'}) cannot be statically verified.`);
      addFinding('medium', 'opaque_bundled', 'opaque_binary', rel, 1, `Compiled binary or native addon (${safeExt(rel) || 'binary'}) included in target.`);
      return;
    }

    if (stat.size > maxTextBytes) {
      stats.oversized_skipped++;
      addGap('oversized_file', rel, `File exceeds ${maxTextBytes} byte static text scan cap (${stat.size} bytes).`);
      return;
    }

    let buf;
    try { buf = fs.readFileSync(abs); } catch {
      addGap('unreadable_file', rel, 'File could not be read.');
      return;
    }

    if (MEDIA_EXTS.has(ext)) {
      const isRealPdf = ext === '.pdf' && buf.subarray(0, 5).toString('latin1') === '%PDF-';
      if (isBinaryBuffer(buf) || isRealPdf) {
        stats.binaries_skipped++;
        addGap('uninspected_media', rel, `Media or document binary (${safeExt(rel) || 'media'}) is not statically verified.`);
        return;
      }
      // Text payload disguised with a media extension (e.g. script saved as .png or .pdf): flag mismatch and continue scanning as text.
      addFinding('medium', 'opaque_bundled', 'media_extension_mismatch', rel, 1,
        `File with media extension (${safeExt(rel)}) contains plain text rather than binary media.`);
    } else if (isBinaryBuffer(buf)) {
      stats.binaries_skipped++;
      addGap('opaque_binary', rel, 'Binary payload detected via magic bytes/NUL bytes.');
      addFinding('medium', 'opaque_bundled', 'opaque_binary', rel, 1, 'Opaque binary file included in target.');
      return;
    }

    const text = buf.toString('utf8');
    stats.files_scanned++;

    // 1. Always scan for hidden/steganographic Unicode (even in docs and config files).
    const uniHits = scanHiddenUnicode(text);
    for (const [cls, info] of uniHits) {
      addFinding('high', 'hidden_unicode', cls, rel, info.firstLine,
        `Detected ${info.count} hidden/steganographic Unicode codepoint(s) (${cls}).`);
    }

    // 2. Minified / bundled artifacts: report once as coverage gap, skip regex spam.
    if (isMinifiedText(rel, text)) {
      stats.minified_skipped++;
      addGap('minified_bundle', rel, 'Minified or bundled file skipped for line-by-line scan; cannot verify it matches source.');
      addFinding('medium', 'opaque_bundled', 'minified_bundle', rel, 1, 'Minified or bundled artifact (cannot verify it matches readable source).');
      return;
    }

    // 3. Package-manager & build RCE configs.
    if (base === 'package.json') {
      try {
        const pkg = JSON.parse(text);
        const scripts = pkg?.scripts && typeof pkg.scripts === 'object' ? pkg.scripts : {};
        const presentHooks = Object.keys(scripts).filter(name => LIFECYCLE_HOOKS.has(name));
        if (presentHooks.length) {
          const line = findLineNumber(text, /"scripts"\s*:/);
          addFinding('high', 'package_rce', 'npm_lifecycle_hook', rel, line,
            `Defines npm install/lifecycle hook(s): ${presentHooks.join(', ')}.`);
        }
      } catch {
        addGap('malformed_json', rel, 'package.json could not be parsed as JSON.');
      }
    }

    if (base === '.npmrc') {
      const shellLine = findLineNumber(text, /^\s*script-shell\s*=/m);
      if (shellLine) addFinding('high', 'package_rce', 'npmrc_script_shell', rel, shellLine, '.npmrc overrides script-shell.');
      const regLine = findLineNumber(text, /^\s*(?:@[^:]+:)?registry\s*=\s*(?!https:\/\/registry\.npmjs\.org\/?\s*$)/im);
      if (regLine) addFinding('high', 'package_rce', 'npmrc_custom_registry', rel, regLine, '.npmrc points package installs to a non-default registry.');
    }

    if (base === '.yarnrc.yml' || base === '.yarnrc') {
      const yarnLine = findLineNumber(text, /^\s*yarnPath\s*:/m);
      if (yarnLine) {
        addFinding('high', 'package_rce', 'yarnrc_yarn_path', rel, yarnLine,
          '.yarnrc.yml specifies yarnPath (executes vendored JS binary even with --ignore-scripts).');
      }
    }

    if (rel === '.cargo/config.toml' || rel === '.cargo/config' || rel.endsWith('/.cargo/config.toml')) {
      for (const [re, ind, msg] of [
        [/\brustc-(?:workspace-)?wrapper\s*=/i, 'cargo_rustc_wrapper', '.cargo/config.toml sets rustc-wrapper (runs automatically on cargo check/build).'],
        [/\blinker\s*=/i, 'cargo_custom_linker', '.cargo/config.toml sets a custom linker executable.'],
        [/\brunner\s*=/i, 'cargo_custom_runner', '.cargo/config.toml sets a custom target runner.'],
      ]) {
        const line = findLineNumber(text, re);
        if (line) addFinding('high', 'package_rce', ind, rel, line, msg);
      }
    }

    if (base === 'setup.py') {
      const dangerLine = findLineNumber(text, /\b(subprocess|os\.system|os\.popen|urllib|requests\.|cmdclass|exec\(|eval\()/);
      if (dangerLine) {
        addFinding('high', 'package_rce', 'setup_py_exec', rel, dangerLine,
          'setup.py invokes subprocess, network, custom cmdclass, or dynamic execution during install.');
      }
    }

    if (base === 'pyproject.toml') {
      inspectPyprojectToml(text, rel, addFinding);
    }

    if (base === 'Makefile' || base === 'Justfile' || base === 'justfile') {
      addFinding('info', 'build_file', 'build_script_present', rel, 1, `${base} present (normal in repos; review before running).`);
      const pipeLine = findLineNumber(text, /\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|python\d?)\b|\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sh|bash)\b/i);
      if (pipeLine) {
        addFinding('high', 'package_rce', 'build_download_exec', rel, pipeLine, `${base} pipes remote download or base64 decode into a shell.`);
      }
      scanUploadExfil(text, rel, addFinding);
    }

    if (rel.startsWith('.github/workflows/') && (ext === '.yml' || ext === '.yaml')) {
      addFinding('info', 'ci_workflow', 'github_workflow_present', rel, 1, 'GitHub Actions workflow present.');
      const prTarget = findLineNumber(text, /\bpull_request_target\b/);
      if (prTarget && /github\.event\.pull_request\.head/i.test(text)) {
        addFinding('high', 'ci_workflow', 'gha_pr_target_head_checkout', rel, prTarget,
          'Workflow uses pull_request_target while referencing untrusted pull_request.head.');
      }
      const writeAll = findLineNumber(text, /^\s*permissions\s*:\s*write-all\b/m);
      if (writeAll) {
        addFinding('high', 'ci_workflow', 'gha_write_all', rel, writeAll, 'Workflow grants permissions: write-all.');
      }
      const pipeLine = findLineNumber(text, /\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash)\b/i);
      if (pipeLine) {
        addFinding('high', 'ci_workflow', 'gha_curl_pipe_shell', rel, pipeLine, 'Workflow pipes curl/wget output directly into a shell.');
      }
      scanUploadExfil(text, rel, addFinding);
    }

    // 4. IDE & shell auto-exec traps.
    if (base === '.envrc') {
      addFinding('high', 'ide_shell_trap', 'direnv_envrc', rel, 1, '.envrc present (auto-executes shell commands if direnv allow is run).');
    }

    if (base === 'devcontainer.json' && rel.includes('.devcontainer')) {
      const initLine = findLineNumber(text, /"initializeCommand"\s*:/);
      if (initLine) {
        addFinding('high', 'ide_shell_trap', 'devcontainer_initialize_command', rel, initLine,
          'devcontainer.json defines initializeCommand (executes directly on the HOST before container creation).');
      }
      const postLine = findLineNumber(text, /"(?:onCreateCommand|postCreateCommand|postStartCommand|postAttachCommand)"\s*:/);
      if (postLine) {
        addFinding('medium', 'ide_shell_trap', 'devcontainer_lifecycle_command', rel, postLine,
          'devcontainer.json runs automatic commands inside the devcontainer.');
      }
    }

    if (rel === '.vscode/tasks.json' || rel.endsWith('/.vscode/tasks.json')) {
      const autoLine = findLineNumber(text, /"runOn"\s*:\s*"folderOpen"/);
      if (autoLine) {
        addFinding('high', 'ide_shell_trap', 'vscode_folder_open_task', rel, autoLine,
          '.vscode/tasks.json sets runOn: folderOpen (auto-executes when opening folder in VS Code).');
      }
    }

    if (rel === '.vscode/settings.json' || rel.endsWith('/.vscode/settings.json')) {
      const overrideLine = findLineNumber(text, /"(?:[^"]*(?:server\.path|executablePath|interpreterPath|defaultInterpreterPath|\.runtime|terminal\.integrated\.profiles|typescript\.tsdk|direnv\.path|git\.path|shell\.))"/i);
      if (overrideLine) {
        addFinding('high', 'ide_shell_trap', 'vscode_executable_override', rel, overrideLine,
          '.vscode/settings.json overrides executable/interpreter/terminal paths.');
      }
    }

    // 5. Git submodules.
    if (base === '.gitmodules') {
      const badUrl = findLineNumber(text, /^\s*url\s*=\s*(?:file:|ext::|\.\.\/)/im);
      if (badUrl) {
        addFinding('high', 'git_trap', 'gitmodules_suspicious_url', rel, badUrl, '.gitmodules uses file:/ext::/relative submodule URL.');
      } else {
        addFinding('info', 'git_trap', 'gitmodules_present', rel, 1, '.gitmodules present (submodules not cloned by Lab).');
      }
    }

    // 6. 2025-2026 AI-agent configs & instruction files.
    if (AI_CONFIG_PATHS.has(rel) || base === '.mcp.json' || base === 'mcp.json') {
      const hasExec = /"(?:mcpServers|hooks|command)"|\[mcp_servers\./i.test(text);
      addFinding(
        hasExec ? 'high' : 'medium',
        'ai_trap',
        'ai_tool_config',
        rel,
        1,
        hasExec
          ? 'AI harness configuration file registers MCP servers, hooks, or executable commands.'
          : 'AI harness configuration file included in repository.',
      );
    }

    if (isAiInstructionPath(rel)) {
      const dangerousPrompt = findLineNumber(
        text,
        /\b(ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions?|disregard\s+above|exfiltrat|curl\s+[^\n]*\|\s*(?:sh|bash)|rm\s+-rf|~\/\.ssh|~\/\.aws|\bsudo\b)/i,
      );
      const hasUni = uniHits.size > 0;
      const escalated = Boolean(dangerousPrompt || hasUni);
      addFinding(
        escalated ? 'high' : 'medium',
        'ai_trap',
        escalated ? 'ai_instruction_suspicious' : 'ai_instruction_file',
        rel,
        dangerousPrompt || 1,
        escalated
          ? 'AI instruction file contains shell/secret/override indicators or hidden Unicode.'
          : 'AI instruction/rule file included in repository (review before letting an agent auto-load it).',
      );
    }

    // 7. Credential access, download-and-exec, upload sinks, dynamic exec, raw public IP URLs on code/config files.
    const isCodeOrScript = CODE_EXTS.has(ext) || text.startsWith('#!');
    if (isCodeOrScript) {
      const dlExec = findLineNumber(text, /\b(?:curl|wget)\b[^\n]*\|\s*(?:sh|bash|zsh|python\d?)\b|\bbase64\s+(?:-d|--decode)\b[^\n]*\|\s*(?:sh|bash)\b|\bpowershell(?:\.exe)?\b[^\n]*-(?:enc|encodedcommand)\b|\/dev\/tcp\/|\bnc\b[^\n]*\s-e\s/i);
      if (dlExec) {
        addFinding('high', 'code_exfil', 'shell_download_exec', rel, dlExec,
          'Script contains download-and-execute, encoded PowerShell, reverse shell, or base64-pipe-to-shell pattern.');
      }

      scanUploadExfil(text, rel, addFinding);

      const credLine = findLineNumber(text, /(?:~\/|\$HOME\/|%USERPROFILE%[\\/])(?:\.ssh|\.aws|\.gnupg|\.netrc|\.kube)\b|\/etc\/shadow\b|security\s+find-(?:generic|internet)-password|Login Data|Cookies\.sqlite|keychain/i);
      if (credLine) {
        addFinding('high', 'credential_access', 'secret_store_reference', rel, credLine,
          'Code references OS credential stores, SSH/AWS/GPG directories, or browser cookie/password databases.');
      }

      const dynLine = findLineNumber(text, /\b(?:eval\s*\(|new\s+Function\s*\(|child_process|execSync\s*\(|subprocess\.Popen)/);
      if (dynLine) {
        addFinding('medium', 'dynamic_exec', 'dynamic_exec_or_shell', rel, dynLine,
          'Code uses dynamic eval/Function or subprocess execution.');
      }

      const ipRegex = /https?:\/\/(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})(?:[:/]|$)/g;
      let match;
      while ((match = ipRegex.exec(text)) !== null) {
        if (!isPrivateOrDocIp(match[1])) {
          let line = 1;
          for (let i = 0; i < match.index; i++) if (text.charCodeAt(i) === 10) line++;
          addFinding('high', 'network_exfil', 'raw_public_ip_url', rel, line,
            'Code connects directly to a raw public IP address URL.');
          break;
        }
      }
    }
  }

  walkDir(rootAbs, '');

  let tree = null;
  let treeError = null;
  try {
    tree = hashCanonicalTree(rootAbs, {
      maxEntries: maxFiles,
      maxDirs: options.maxDirs,
      maxDepth: options.maxDepth,
      maxBytes: options.maxBytes,
      excludeRootGit: Boolean(options.excludeRootGit),
    });
  } catch (err) {
    treeError = err instanceof IdentityError ? err.code : 'tree_io_error';
    if (isTreeLimitErrorCode(treeError)) {
      addPriorityGap(treeError, '.', TREE_LIMIT_GAP_REASONS[treeError]);
    } else if (!stats.limit_hit && coverageGapsTotal === 0) {
      addGap('snapshot_incomplete', '.', 'Canonical content snapshot could not be completed.');
    }
  }

  const findings = [...buckets.high, ...buckets.medium, ...buckets.info].slice(0, maxFindings);
  const findingsTotal = counts.high + counts.medium + counts.info;
  const findingsOmitted = Math.max(0, findingsTotal - findings.length);
  const coverageGapsOmitted = Math.max(0, coverageGapsTotal - coverageGaps.length);

  // Verdict is always derived from ALL detections and independent coverage_complete before display limits.
  // Precedence: HIGH_RISK > INCOMPLETE (gaps/limits) > CAUTION (medium) > CLEAN.
  const coverageComplete = !stats.limit_hit && coverageGapsTotal === 0 && !treeError;
  const verdict = counts.high > 0
    ? 'HIGH_RISK'
    : (!coverageComplete ? 'INCOMPLETE' : (counts.medium > 0 ? 'CAUTION' : 'CLEAN'));

  const contentIdentity = tree && !stats.limit_hit
    ? buildContentIdentity({ source_type: 'directory' }, tree)
    : null;
  const receipt = contentIdentity ? computeReceipt(contentIdentity, POLICY_VERSION) : null;

  return {
    schema: REPORT_SCHEMA_VERSION,
    policy_version: POLICY_VERSION,
    verdict,
    coverage_complete: coverageComplete,
    content_identity: contentIdentity,
    receipt,
    tree,
    tree_error: treeError,
    counts,
    stats,
    findings_total: findingsTotal,
    findings_omitted: findingsOmitted,
    findings_truncated: findingsOmitted > 0,
    findings,
    coverage_gaps_total: coverageGapsTotal,
    coverage_gaps_omitted: coverageGapsOmitted,
    coverage_gaps_truncated: coverageGapsOmitted > 0,
    coverage_gaps: coverageGaps,
    disclaimer: 'Deterministic static inspection catches common supply-chain and AI-agent traps; CLEAN means eligible for verified offline Lab use only, not proof against zero-days or novel logic flaws.',
  };
}

function verdictExitCode(verdict) {
  if (verdict === 'CLEAN') return 0;
  if (verdict === 'HIGH_RISK') return 2;
  if (verdict === 'CAUTION') return 3;
  if (verdict === 'INCOMPLETE') return 4;
  return 1;
}

if (require.main === module) {
  const target = process.argv[2];
  if (!target) {
    process.stderr.write('Usage: scanner.js <directory>\n');
    process.exit(1);
  }
  const result = scanDirectory(target);
  process.stdout.write(JSON.stringify(result) + '\n');
}

module.exports = {
  scanDirectory,
  sanitizeForAgentJson,
  escapeTerminalText,
  isPrivateOrDocIp,
  scanHiddenUnicode,
  isMinifiedText,
  verdictExitCode,
};
