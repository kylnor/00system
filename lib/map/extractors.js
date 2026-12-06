'use strict';

const path = require('node:path');
const toml = require('smol-toml');

const TS_JS_EXTS = new Set(['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts']);
const RESOLVE_EXTS = ['.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs', '.mts', '.cts'];
const HTTP_METHODS = new Set(['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS']);

const NON_TABLE_FROM_RECEIVERS = new Set([
  'Buffer',
  'Array',
  'Uint8Array',
  'Uint16Array',
  'Uint32Array',
  'Uint8ClampedArray',
  'Int8Array',
  'Int16Array',
  'Int32Array',
  'Float32Array',
  'Float64Array',
  'BigInt64Array',
  'BigUint64Array',
  'Set',
  'Map',
  'Object',
  'storage',
]);

function computeLineOffsets(text) {
  const offsets = [0];
  for (let i = 0; i < text.length; i++) {
    if (text.charCodeAt(i) === 10) offsets.push(i + 1);
  }
  return offsets;
}

function offsetToLine(offsets, index) {
  let lo = 0;
  let hi = offsets.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if (offsets[mid] <= index) lo = mid + 1;
    else hi = mid - 1;
  }
  return hi + 1;
}

const REGEX_PREV_KEYWORDS = new Set([
  'return', 'case', 'throw', 'in', 'of', 'typeof', 'void', 'delete',
  'new', 'else', 'do', 'yield', 'await', 'instanceof',
]);

function canStartRegex(buf, pos) {
  let j = pos - 1;
  while (j >= 0 && (buf[j] === ' ' || buf[j] === '\t' || buf[j] === '\r' || buf[j] === '\n')) {
    j--;
  }
  if (j < 0) return true;
  const prev = buf[j];
  // Postfix ++ / -- followed by / is division, never a regex literal
  if ((prev === '+' || prev === '-') && j > 0 && buf[j - 1] === prev) {
    return false;
  }
  if ('([\{,;:!|&?^~+-*%<>=/'.includes(prev)) return true;
  if (/[A-Za-z0-9_$]/.test(prev)) {
    let start = j;
    while (start > 0 && /[A-Za-z0-9_$]/.test(buf[start - 1])) start--;
    let word = '';
    for (let k = start; k <= j; k++) word += buf[k];
    return REGEX_PREV_KEYWORDS.has(word);
  }
  return false;
}

/**
 * Strip JS/TS // and /* * / comments while preserving string literals, regex literals,
 * and exact line numbers.
 */
function stripJsComments(src) {
  const out = new Array(src.length);
  let i = 0;
  let state = 'code'; // code | single | double | template | line | block | regex | regexClass
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (state === 'code') {
      if (ch === '/' && next === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'line';
      } else if (ch === '/' && next === '*') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'block';
      } else if (ch === '/' && canStartRegex(out, i)) {
        out[i] = ch;
        i++;
        state = 'regex';
      } else if (ch === "'") {
        out[i] = ch;
        i++;
        state = 'single';
      } else if (ch === '"') {
        out[i] = ch;
        i++;
        state = 'double';
      } else if (ch === '`') {
        out[i] = ch;
        i++;
        state = 'template';
      } else {
        out[i] = ch;
        i++;
      }
    } else if (state === 'regex') {
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else if (ch === '[') {
        i++;
        state = 'regexClass';
      } else if (ch === '/' || ch === '\n') {
        i++;
        state = 'code';
      } else {
        i++;
      }
    } else if (state === 'regexClass') {
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else if (ch === ']') {
        i++;
        state = 'regex';
      } else if (ch === '\n') {
        i++;
        state = 'code';
      } else {
        i++;
      }
    } else if (state === 'line') {
      if (ch === '\n') {
        out[i] = '\n';
        state = 'code';
      } else {
        out[i] = ' ';
      }
      i++;
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'code';
      } else {
        out[i] = ch === '\n' ? '\n' : ' ';
        i++;
      }
    } else if (state === 'single') {
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else {
        if (ch === "'" || ch === '\n') state = 'code';
        i++;
      }
    } else if (state === 'double') {
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else {
        if (ch === '"' || ch === '\n') state = 'code';
        i++;
      }
    } else if (state === 'template') {
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else {
        if (ch === '`') state = 'code';
        i++;
      }
    }
  }
  return out.join('');
}

/**
 * Strip Python # comments while preserving strings and exact line numbers.
 */
function stripPyComments(src) {
  const out = new Array(src.length);
  let i = 0;
  let state = 'code'; // code | s1 | d1 | s3 | d3 | line
  while (i < src.length) {
    const ch = src[i];
    if (state === 'code') {
      if (ch === '#') {
        out[i] = ' ';
        i++;
        state = 'line';
      } else if (src.startsWith("'''", i)) {
        out[i] = "'"; out[i + 1] = "'"; out[i + 2] = "'";
        i += 3;
        state = 's3';
      } else if (src.startsWith('"""', i)) {
        out[i] = '"'; out[i + 1] = '"'; out[i + 2] = '"';
        i += 3;
        state = 'd3';
      } else if (ch === "'") {
        out[i] = ch;
        i++;
        state = 's1';
      } else if (ch === '"') {
        out[i] = ch;
        i++;
        state = 'd1';
      } else {
        out[i] = ch;
        i++;
      }
    } else if (state === 'line') {
      if (ch === '\n') {
        out[i] = '\n';
        state = 'code';
      } else {
        out[i] = ' ';
      }
      i++;
    } else if (state === 's1' || state === 'd1') {
      const quote = state === 's1' ? "'" : '"';
      out[i] = ch;
      if (ch === '\\' && i + 1 < src.length) {
        out[i + 1] = src[i + 1];
        i += 2;
      } else {
        if (ch === quote || ch === '\n') state = 'code';
        i++;
      }
    } else if (state === 's3' || state === 'd3') {
      const delim = state === 's3' ? "'''" : '"""';
      if (ch === '\\' && i + 1 < src.length) {
        out[i] = ch;
        out[i + 1] = src[i + 1];
        i += 2;
      } else if (src.startsWith(delim, i)) {
        out[i] = delim[0]; out[i + 1] = delim[1]; out[i + 2] = delim[2];
        i += 3;
        state = 'code';
      } else {
        out[i] = ch;
        i++;
      }
    }
  }
  return out.join('');
}

/**
 * Strip SQL -- and /* * / comments while preserving single-quoted strings and exact line numbers.
 */
function stripSqlComments(src) {
  const out = new Array(src.length);
  let i = 0;
  let state = 'code'; // code | single | line | block
  while (i < src.length) {
    const ch = src[i];
    const next = src[i + 1];
    if (state === 'code') {
      if (ch === '-' && next === '-') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'line';
      } else if (ch === '/' && next === '*') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'block';
      } else if (ch === "'") {
        out[i] = ch;
        i++;
        state = 'single';
      } else {
        out[i] = ch;
        i++;
      }
    } else if (state === 'line') {
      if (ch === '\n') {
        out[i] = '\n';
        state = 'code';
      } else {
        out[i] = ' ';
      }
      i++;
    } else if (state === 'block') {
      if (ch === '*' && next === '/') {
        out[i] = ' ';
        out[i + 1] = ' ';
        i += 2;
        state = 'code';
      } else {
        out[i] = ch === '\n' ? '\n' : ' ';
        i++;
      }
    } else if (state === 'single') {
      out[i] = ch;
      if (ch === "'" && next === "'") {
        out[i + 1] = next;
        i += 2;
      } else {
        if (ch === "'") state = 'code';
        i++;
      }
    }
  }
  return out.join('');
}

function parseJsonc(content) {
  const cleaned = stripJsComments(content).replace(/,\s*([}\]])/g, '$1');
  return JSON.parse(cleaned);
}

function loadPathAliases(configFiles, readFileText) {
  // Returns array of { dir, baseUrl, aliases: [{ prefix, targets }] } sorted deepest dir first
  const configs = [];
  for (const relPath of configFiles) {
    const base = path.posix.basename(relPath);
    if (base !== 'tsconfig.json' && base !== 'jsconfig.json') continue;
    let parsed;
    try {
      parsed = parseJsonc(readFileText(relPath));
    } catch {
      continue;
    }
    const opts = parsed && parsed.compilerOptions;
    if (!opts || typeof opts !== 'object') continue;
    const dir = path.posix.dirname(relPath);
    const dirPrefix = dir === '.' ? '' : dir;
    const baseUrl = typeof opts.baseUrl === 'string'
      ? path.posix.normalize(path.posix.join(dirPrefix, opts.baseUrl))
      : dirPrefix;
    const aliases = [];
    if (opts.paths && typeof opts.paths === 'object') {
      for (const [pattern, targets] of Object.entries(opts.paths)) {
        if (!Array.isArray(targets) || !targets.length) continue;
        if (pattern.endsWith('/*')) {
          const prefix = pattern.slice(0, -1); // keeps trailing '/'
          const resolvedTargets = targets
            .filter(t => typeof t === 'string')
            .map(t => (t.endsWith('/*') ? t.slice(0, -1) : t));
          aliases.push({ prefix, exact: false, targets: resolvedTargets });
        } else {
          aliases.push({ prefix: pattern, exact: true, targets: targets.filter(t => typeof t === 'string') });
        }
      }
    }
    if (aliases.length > 0 || opts.baseUrl) {
      configs.push({ dir: dirPrefix, baseUrl: baseUrl === '.' ? '' : baseUrl, aliases });
    }
  }
  configs.sort((a, b) => b.dir.length - a.dir.length);
  return configs;
}

function tryResolveCandidate(basePosix, fileSet) {
  const norm = path.posix.normalize(basePosix).replace(/^\.\//, '');
  if (fileSet.has(norm)) return norm;

  // TypeScript ESM often imports './foo.js' when source is './foo.ts'
  const ext = path.posix.extname(norm);
  if (ext === '.js' || ext === '.mjs' || ext === '.cjs') {
    const stem = norm.slice(0, -ext.length);
    for (const alt of ['.ts', '.tsx', '.mts', '.cts', '.jsx']) {
      if (fileSet.has(stem + alt)) return stem + alt;
    }
  }

  for (const tryExt of RESOLVE_EXTS) {
    if (fileSet.has(norm + tryExt)) return norm + tryExt;
  }
  for (const tryExt of RESOLVE_EXTS) {
    if (fileSet.has(`${norm}/index${tryExt}`)) return `${norm}/index${tryExt}`;
  }
  return null;
}

function resolveTsJsImport(fromFile, specifier, fileSet, aliasConfigs) {
  if (!specifier || specifier.startsWith('node:')) return null;
  if (specifier.startsWith('./') || specifier.startsWith('../') || specifier === '.' || specifier === '..') {
    const fromDir = path.posix.dirname(fromFile);
    const joined = fromDir === '.' ? specifier : path.posix.join(fromDir, specifier);
    return tryResolveCandidate(joined, fileSet);
  }
  for (const cfg of aliasConfigs) {
    if (cfg.dir && !(fromFile === cfg.dir || fromFile.startsWith(cfg.dir + '/'))) {
      continue;
    }
    for (const alias of cfg.aliases) {
      if (alias.exact && specifier === alias.prefix) {
        for (const target of alias.targets) {
          const base = cfg.baseUrl ? path.posix.join(cfg.baseUrl, target) : target;
          const hit = tryResolveCandidate(base, fileSet);
          if (hit) return hit;
        }
      } else if (!alias.exact && specifier.startsWith(alias.prefix)) {
        const rest = specifier.slice(alias.prefix.length);
        for (const target of alias.targets) {
          const base = cfg.baseUrl ? path.posix.join(cfg.baseUrl, target + rest) : (target + rest);
          const hit = tryResolveCandidate(base, fileSet);
          if (hit) return hit;
        }
      }
    }
  }
  return null;
}

function parseImportClause(clause) {
  if (!clause) return { symbols: [], hasDefaultImport: false };
  const symbols = [];
  let hasDefaultImport = false;
  const beforeFrom = clause.replace(/\s+from\s*$/, '').trim();
  const defMatch = beforeFrom.match(/^([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*,|$)/);
  if (defMatch && defMatch[1] !== 'type') {
    hasDefaultImport = true;
    symbols.push(defMatch[1]);
  }
  const braceMatch = clause.match(/\{([^}]+)\}/);
  if (braceMatch) {
    for (const part of braceMatch[1].split(',')) {
      const cleanedPart = part.trim().replace(/^type\s+/, '');
      if (!cleanedPart) continue;
      const name = cleanedPart.split(/\s+as\s+/)[0].trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !symbols.includes(name)) {
        symbols.push(name);
      }
    }
  }
  return { symbols, hasDefaultImport };
}

function parseNamedSpecifiers(clause) {
  return parseImportClause(clause).symbols;
}

function parseExportedSpecifiers(clause) {
  if (!clause) return [];
  const braceMatch = clause.match(/\{([^}]+)\}/);
  if (!braceMatch) return [];
  return braceMatch[1]
    .split(',')
    .map(part => part.trim().replace(/^type\s+/, ''))
    .filter(Boolean)
    .map(part => {
      const pieces = part.split(/\s+as\s+/);
      return (pieces[1] || pieces[0]).trim();
    })
    .filter(name => /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name));
}

function detectNextRoute(relPath, exportsList) {
  // App Router page
  let m = relPath.match(/^(?:src\/)?app\/(.*\/)?page\.(?:tsx?|jsx?|mjs)$/);
  if (m) {
    const rawSegs = (m[1] || '').split('/').filter(Boolean);
    const routeSegs = rawSegs.filter(s => !(s.startsWith('(') && s.endsWith(')')));
    return {
      kind: 'page',
      route: '/' + routeSegs.join('/'),
      methods: ['GET'],
    };
  }
  // App Router API route
  m = relPath.match(/^(?:src\/)?app\/(.*\/)?route\.(?:tsx?|jsx?|mjs)$/);
  if (m) {
    const rawSegs = (m[1] || '').split('/').filter(Boolean);
    const routeSegs = rawSegs.filter(s => !(s.startsWith('(') && s.endsWith(')')));
    const methods = exportsList.filter(name => HTTP_METHODS.has(name));
    return {
      kind: 'api',
      route: '/' + routeSegs.join('/'),
      methods: methods.length ? methods : ['HANDLER'],
    };
  }
  // Pages Router API route
  m = relPath.match(/^(?:src\/)?pages\/(api\/.+)\.(?:tsx?|jsx?|mjs)$/);
  if (m) {
    const routePath = '/' + m[1].replace(/\/index$/, '');
    return {
      kind: 'api',
      route: routePath,
      methods: ['HANDLER'],
    };
  }
  return null;
}

function skipBalancedParens(src, openIdx) {
  let i = openIdx + 1;
  let depth = 1;
  let quote = null;
  let inRegex = false;
  let inRegexClass = false;
  while (i < src.length && depth > 0) {
    const ch = src[i];
    if (quote) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (ch === quote) quote = null;
      i++;
      continue;
    }
    if (inRegex) {
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (inRegexClass) {
        if (ch === ']') inRegexClass = false;
        else if (ch === '\n') { inRegex = false; inRegexClass = false; }
      } else if (ch === '[') {
        inRegexClass = true;
      } else if (ch === '/' || ch === '\n') {
        inRegex = false;
      }
      i++;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
    } else if (ch === '/' && src[i + 1] !== '/' && src[i + 1] !== '*' && canStartRegex(src, i)) {
      inRegex = true;
    } else if (ch === '(') {
      depth++;
    } else if (ch === ')') {
      depth--;
    }
    i++;
  }
  return i;
}

function classifyTableOpAt(src, startIdx) {
  let i = startIdx;
  let steps = 0;
  let sawSelect = false;
  while (i < src.length && steps < 24) {
    while (i < src.length && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r' || src[i] === '\n')) {
      i++;
    }
    if (src[i] === '?' && src[i + 1] === '.') {
      i += 2;
    } else if (src[i] === '.') {
      i += 1;
    } else {
      break;
    }
    while (i < src.length && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r' || src[i] === '\n')) {
      i++;
    }
    const idStart = i;
    while (i < src.length && /[A-Za-z0-9_$]/.test(src[i])) i++;
    const method = src.slice(idStart, i);
    if (!method) break;
    while (i < src.length && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r' || src[i] === '\n')) {
      i++;
    }
    // Optional TypeScript generic type args before call: .select<Row>(...)
    if (src[i] === '<') {
      let angle = 1;
      let j = i + 1;
      while (j < src.length && angle > 0 && j - i < 200) {
        if (src[j] === '<') angle++;
        else if (src[j] === '>') angle--;
        j++;
      }
      if (angle === 0) {
        i = j;
        while (i < src.length && (src[i] === ' ' || src[i] === '\t' || src[i] === '\r' || src[i] === '\n')) {
          i++;
        }
      }
    }
    if (src[i] === '(') {
      if (method === 'insert' || method === 'update' || method === 'upsert' || method === 'delete') {
        return 'write';
      }
      if (method === 'select') {
        sawSelect = true;
      }
      i = skipBalancedParens(src, i);
      steps++;
    } else {
      break;
    }
  }
  return sawSelect ? 'read' : 'ref';
}

function normalizeTableName(schema, table) {
  const t = String(table || '').replace(/^"|"$/g, '').toLowerCase();
  if (!t || !/^[a-z_][a-z0-9_]*$/.test(t)) return null;
  if (schema) {
    const s = String(schema).replace(/^"|"$/g, '').toLowerCase();
    if (s === 'pg_catalog' || s === 'information_schema') return null;
    if (s && s !== 'public') return `${s}.${t}`;
  }
  return t;
}

function extractRawSqlRefs(cleaned, offsets, relPath, knownTables, out) {
  if (!knownTables || knownTables.size === 0) return;
  const patterns = [
    { re: /\bINSERT\s+INTO\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi, op: 'write' },
    { re: /\bUPDATE\s+(?:ONLY\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)\s+SET\b/gi, op: 'write' },
    { re: /\bDELETE\s+FROM\s+(?:ONLY\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi, op: 'write' },
    { re: /\b(?:FROM|JOIN)\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi, op: 'read' },
  ];
  for (const { re, op } of patterns) {
    let m;
    while ((m = re.exec(cleaned)) !== null) {
      if (op === 'read') {
        const before = cleaned.slice(Math.max(0, m.index - 16), m.index);
        if (/\bDELETE\s+$/i.test(before)) continue;
      }
      const tbl = normalizeTableName(m[1], m[2]);
      if (!tbl || !knownTables.has(tbl)) continue;
      const line = offsetToLine(offsets, m.index);
      out.push({ table: tbl, op, file: relPath, line });
    }
  }
}

function extractTsJs(relPath, content, ctx) {
  const cleaned = stripJsComments(content);
  const offsets = computeLineOffsets(cleaned);

  const imports = [];
  const exportsList = [];
  const exportSet = new Set();
  let defaultExport = null;
  const tableRefs = [];
  const envVars = [];

  const addExport = name => {
    if (name && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(name) && !exportSet.has(name)) {
      exportSet.add(name);
      exportsList.push(name);
    }
  };

  // 1. Static imports: import ... from 'spec' or import 'spec'
  const importRe = /(?:^|[\n;])\s*import\s+(?:type\s+)?([^;'"]*?\s+from\s+)?['"]([^'"]+)['"]/g;
  let m;
  while ((m = importRe.exec(cleaned)) !== null) {
    const clause = m[1] || '';
    const specifier = m[2];
    const line = offsetToLine(offsets, m.index + (m[0].startsWith('\n') || m[0].startsWith(';') ? 1 : 0));
    const resolved = resolveTsJsImport(relPath, specifier, ctx.fileSet, ctx.aliasConfigs);
    const parsedClause = parseImportClause(clause);
    imports.push({
      specifier,
      resolved,
      symbols: parsedClause.symbols,
      hasDefaultImport: parsedClause.hasDefaultImport,
      file: relPath,
      line,
    });
  }

  // 2. Re-exports: export { a, b as GET } from 'spec' | export * from 'spec'
  const reExportRe = /(?:^|[\n;])\s*export\s+(?:type\s+)?(\*(?:\s+as\s+[A-Za-z_$][A-Za-z0-9_$]*)?|\{[^;]*?\})\s+from\s+['"]([^'"]+)['"]/g;
  while ((m = reExportRe.exec(cleaned)) !== null) {
    const clause = m[1];
    const specifier = m[2];
    const line = offsetToLine(offsets, m.index + (m[0].startsWith('\n') || m[0].startsWith(';') ? 1 : 0));
    const resolved = resolveTsJsImport(relPath, specifier, ctx.fileSet, ctx.aliasConfigs);
    const importedSymbols = parseNamedSpecifiers(clause);
    const exportedSymbols = parseExportedSpecifiers(clause);
    for (const sym of exportedSymbols) addExport(sym);
    imports.push({
      specifier,
      resolved,
      symbols: importedSymbols,
      file: relPath,
      line,
    });
  }

  // 3. CommonJS require('spec') & dynamic import('spec')
  const dynRe = /\b(?:require|import)\s*\(\s*['"]([^'"]+)['"]\s*\)/g;
  while ((m = dynRe.exec(cleaned)) !== null) {
    const specifier = m[1];
    const line = offsetToLine(offsets, m.index);
    const resolved = resolveTsJsImport(relPath, specifier, ctx.fileSet, ctx.aliasConfigs);
    imports.push({
      specifier,
      resolved,
      symbols: [],
      file: relPath,
      line,
    });
  }

  // 4. Exports
  const declExportRe = /(?:^|[\n;])\s*export\s+(default\s+)?(?:async\s+)?(?:function\*?|class|const|let|var|type|interface|enum)\s+([A-Za-z_$][A-Za-z0-9_$]*)/g;
  while ((m = declExportRe.exec(cleaned)) !== null) {
    addExport(m[2]);
    if (m[1]) defaultExport = m[2];
  }
  const defaultIdentExportRe = /(?:^|[\n;])\s*export\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)(?:\s*[;\n]|$)/g;
  while ((m = defaultIdentExportRe.exec(cleaned)) !== null) {
    if (!['async', 'function', 'class'].includes(m[1])) {
      addExport(m[1]);
      defaultExport = m[1];
    }
  }
  const namedExportRe = /(?:^|[\n;])\s*export\s+(?:type\s+)?\{([^}]+)\}(?!\s*from\b)/g;
  while ((m = namedExportRe.exec(cleaned)) !== null) {
    for (const part of m[1].split(',')) {
      const trimmed = part.trim().replace(/^type\s+/, '');
      if (!trimmed) continue;
      const pieces = trimmed.split(/\s+as\s+/);
      addExport((pieces[1] || pieces[0]).trim());
    }
  }
  const cjsPropExportRe = /\b(?:module\.)?exports\.([A-Za-z_$][A-Za-z0-9_$]*)\s*=/g;
  while ((m = cjsPropExportRe.exec(cleaned)) !== null) {
    addExport(m[1]);
  }
  const cjsObjExportRe = /\bmodule\.exports\s*=\s*\{([^}]+)\}/g;
  while ((m = cjsObjExportRe.exec(cleaned)) !== null) {
    for (const part of m[1].split(',')) {
      const key = part.trim().split(/[:\s]/)[0].trim();
      addExport(key);
    }
  }

  // 5. Supabase / query-builder .from('table')
  const fromRe = /([A-Za-z_$][A-Za-z0-9_$]*)?\s*\.from\s*\(\s*['"]([a-zA-Z_][a-zA-Z0-9_.]*)['"]\s*\)/g;
  while ((m = fromRe.exec(cleaned)) !== null) {
    const receiver = m[1] || '';
    if (NON_TABLE_FROM_RECEIVERS.has(receiver)) continue;
    const raw = m[2];
    const parts = raw.split('.');
    const tbl = parts.length === 2 ? normalizeTableName(parts[0], parts[1]) : normalizeTableName(null, parts[0]);
    if (!tbl || tbl.length < 2) continue;
    const line = offsetToLine(offsets, m.index);
    tableRefs.push({
      table: tbl,
      op: classifyTableOpAt(cleaned, m.index + m[0].length),
      file: relPath,
      line,
    });
  }

  // 6. Raw SQL references (filtered against known schema tables)
  extractRawSqlRefs(cleaned, offsets, relPath, ctx.knownTables, tableRefs);

  // 7. Env vars (names only)
  const envDotRe = /\b(?:process\.env|import\.meta\.env)\??\.([A-Z_][A-Z0-9_]*)\b/g;
  while ((m = envDotRe.exec(cleaned)) !== null) {
    envVars.push({ name: m[1], file: relPath, line: offsetToLine(offsets, m.index) });
  }
  const envBracketRe = /\bprocess\.env\s*\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\]/g;
  while ((m = envBracketRe.exec(cleaned)) !== null) {
    envVars.push({ name: m[1], file: relPath, line: offsetToLine(offsets, m.index) });
  }
  const denoEnvRe = /\bDeno\.env\.get\s*\(\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\)/g;
  while ((m = denoEnvRe.exec(cleaned)) !== null) {
    envVars.push({ name: m[1], file: relPath, line: offsetToLine(offsets, m.index) });
  }
  const envDestructRe = /\b(?:const|let|var)\s*\{([^}]+)\}\s*=\s*process\.env\b/g;
  while ((m = envDestructRe.exec(cleaned)) !== null) {
    const line = offsetToLine(offsets, m.index);
    for (const part of m[1].split(',')) {
      const key = part.trim().split(/[:=\s]/)[0].trim();
      if (/^[A-Z_][A-Z0-9_]*$/.test(key)) {
        envVars.push({ name: key, file: relPath, line });
      }
    }
  }

  const route = detectNextRoute(relPath, exportsList);

  return {
    language: relPath.endsWith('.ts') || relPath.endsWith('.tsx') || relPath.endsWith('.mts') || relPath.endsWith('.cts')
      ? 'typescript'
      : 'javascript',
    imports,
    exports: exportsList,
    defaultExport,
    route,
    tableRefs,
    envVars,
  };
}

function resolvePythonImport(fromFile, moduleSpec, fileSet) {
  if (!moduleSpec) return null;
  let baseDir = '';
  let mod = moduleSpec;
  if (mod.startsWith('.')) {
    const dotsMatch = mod.match(/^(\.+)(.*)$/);
    const dots = dotsMatch[1].length;
    mod = dotsMatch[2];
    baseDir = path.posix.dirname(fromFile);
    for (let i = 1; i < dots; i++) {
      baseDir = path.posix.dirname(baseDir);
    }
    if (baseDir === '.') baseDir = '';
  }
  const parts = mod ? mod.split('.').filter(Boolean) : [];
  const joined = baseDir ? path.posix.join(baseDir, ...parts) : parts.join('/');
  if (!joined) return null;
  if (fileSet.has(`${joined}.py`)) return `${joined}.py`;
  if (fileSet.has(`${joined}/__init__.py`)) return `${joined}/__init__.py`;
  return null;
}

function extractPython(relPath, content, ctx) {
  const cleaned = stripPyComments(content);
  const offsets = computeLineOffsets(cleaned);

  const imports = [];
  const exportsList = [];
  const tableRefs = [];
  const envVars = [];
  const entrypoints = [];

  // import a, b.c as d
  const impRe = /^[ \t]*import[ \t]+([^\n;]+)/gm;
  let m;
  while ((m = impRe.exec(cleaned)) !== null) {
    const line = offsetToLine(offsets, m.index);
    for (const item of m[1].split(',')) {
      const mod = item.trim().split(/\s+as\s+/)[0].trim();
      if (!mod || !/^[A-Za-z_][A-Za-z0-9_.]*$/.test(mod)) continue;
      imports.push({
        specifier: mod,
        resolved: resolvePythonImport(relPath, mod, ctx.fileSet),
        symbols: [],
        file: relPath,
        line,
      });
    }
  }

  // from x.y import a, b  (single-line or parenthesized multi-line)
  const fromImpRe = /^[ \t]*from[ \t]+(\.*[A-Za-z0-9_.]*)[ \t]+import[ \t]+(?:\(([^)]*)\)|([^\n;]+))/gm;
  while ((m = fromImpRe.exec(cleaned)) !== null) {
    const line = offsetToLine(offsets, m.index);
    const mod = m[1].trim();
    const rawSyms = m[2] !== undefined ? m[2] : m[3];
    const symbols = rawSyms
      .split(',')
      .map(s => s.trim().split(/\s+as\s+/)[0].trim())
      .filter(s => /^[A-Za-z_][A-Za-z0-9_]*$/.test(s));
    const baseResolved = resolvePythonImport(relPath, mod, ctx.fileSet);
    let emittedSubmodule = false;
    for (const sym of symbols) {
      const subSpec = mod.endsWith('.') ? `${mod}${sym}` : `${mod}.${sym}`;
      const subResolved = resolvePythonImport(relPath, subSpec, ctx.fileSet);
      if (subResolved && subResolved !== baseResolved) {
        emittedSubmodule = true;
        imports.push({
          specifier: subSpec,
          resolved: subResolved,
          symbols: [],
          file: relPath,
          line,
        });
      }
    }
    if (baseResolved || !emittedSubmodule) {
      imports.push({
        specifier: mod,
        resolved: baseResolved,
        symbols,
        file: relPath,
        line,
      });
    }
  }

  // Top-level defs & classes
  const defRe = /^(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)/gm;
  while ((m = defRe.exec(cleaned)) !== null) {
    if (!m[1].startsWith('_')) exportsList.push(m[1]);
  }

  // Main entrypoint & FastAPI/Flask routes
  const mainRe = /^\s*if\s+__name__\s*==\s*['"]__main__['"]\s*:/gm;
  if ((m = mainRe.exec(cleaned)) !== null) {
    entrypoints.push({ kind: 'python-main', route: relPath, methods: ['CLI'], line: offsetToLine(offsets, m.index) });
  }
  const pyRouteRe = /^\s*@[A-Za-z_][A-Za-z0-9_.]*\.(get|post|put|patch|delete|route)\s*\(\s*['"]([^'"]+)['"]/gim;
  while ((m = pyRouteRe.exec(cleaned)) !== null) {
    entrypoints.push({
      kind: 'api',
      route: m[2],
      methods: [m[1].toUpperCase()],
      line: offsetToLine(offsets, m.index),
    });
  }

  // Env vars
  const pyEnvRe = /\bos\.(?:environ(?:\.get)?|getenv)\s*(?:\[|\()\s*['"]([A-Z_][A-Z0-9_]*)['"]/g;
  while ((m = pyEnvRe.exec(cleaned)) !== null) {
    envVars.push({ name: m[1], file: relPath, line: offsetToLine(offsets, m.index) });
  }

  extractRawSqlRefs(cleaned, offsets, relPath, ctx.knownTables, tableRefs);

  return {
    language: 'python',
    imports,
    exports: Array.from(new Set(exportsList)),
    entrypoints,
    tableRefs,
    envVars,
  };
}

function isTestFile(posixPath) {
  const lower = posixPath.toLowerCase();
  if (lower.startsWith('tests/') || lower.startsWith('test/') || lower.startsWith('__tests__/')) return true;
  if (lower.includes('/tests/') || lower.includes('/__tests__/')) return true;
  if (/\.(?:test|spec)\.[a-z]+$/i.test(lower)) return true;
  return false;
}

function extractSql(relPath, content) {
  const cleaned = stripSqlComments(content);
  const offsets = computeLineOffsets(cleaned);
  const isTest = isTestFile(relPath);

  const tablesCreated = [];
  const tablesAltered = [];
  const rlsEnabled = [];
  const rlsDisabled = [];
  const rlsPolicies = [];

  const createRe = /\bCREATE\s+(?:UNLOGGED\s+|TEMP\s+|TEMPORARY\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi;
  let m;
  while ((m = createRe.exec(cleaned)) !== null) {
    const tbl = normalizeTableName(m[1], m[2]);
    if (!tbl) continue;
    tablesCreated.push({ table: tbl, file: relPath, line: offsetToLine(offsets, m.index), isTest });
  }

  const alterRe = /\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi;
  while ((m = alterRe.exec(cleaned)) !== null) {
    const tbl = normalizeTableName(m[1], m[2]);
    if (!tbl) continue;
    const line = offsetToLine(offsets, m.index);
    const tail = cleaned.slice(m.index + m[0].length, m.index + m[0].length + 120);
    if (/^\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(tail)) {
      rlsEnabled.push({ table: tbl, file: relPath, line, offset: m.index, isTest });
    } else if (/^\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(tail)) {
      rlsDisabled.push({ table: tbl, file: relPath, line, offset: m.index, isTest });
    } else {
      tablesAltered.push({ table: tbl, file: relPath, line, isTest });
    }
  }

  const policyRe = /\bCREATE\s+POLICY\s+(?:"([^"]+)"|([a-zA-Z_][a-zA-Z0-9_]*))\s+ON\s+(?:(?:"?([a-zA-Z_][a-zA-Z0-9_]*)"?\.)?"?([a-zA-Z_][a-zA-Z0-9_]*)"?)/gi;
  while ((m = policyRe.exec(cleaned)) !== null) {
    const policy = m[1] || m[2];
    const tbl = normalizeTableName(m[3], m[4]);
    if (!tbl) continue;
    rlsPolicies.push({ table: tbl, policy, file: relPath, line: offsetToLine(offsets, m.index), isTest });
  }

  return {
    language: 'sql',
    isTest,
    tablesCreated,
    tablesAltered,
    rlsEnabled,
    rlsDisabled,
    rlsPolicies,
  };
}

function findKeyLineInRange(content, key, startIndex = 0, endIndex = content.length) {
  const escaped = key.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const slice = content.slice(startIndex, endIndex);
  const anchored = new RegExp(`^[ \\t]*["']?${escaped}["']?[ \\t]*[:=]`, 'm');
  let m = anchored.exec(slice);
  if (!m) {
    const inline = new RegExp(`(?<![A-Za-z0-9_$])["']?${escaped}["']?[ \\t]*[:=]`, 'm');
    m = inline.exec(slice);
  }
  if (!m) return 1;
  const offsets = computeLineOffsets(content);
  return offsetToLine(offsets, startIndex + m.index);
}

function findRootVarsRange(content, isToml) {
  if (isToml) {
    // Root [vars] table section
    const secMatch = content.match(/^[ \t]*\[[ \t]*vars[ \t]*\][ \t]*(?:#.*)?$/m);
    if (secMatch) {
      const start = secMatch.index;
      const rest = content.slice(start + secMatch[0].length);
      const nextSec = rest.match(/^[ \t]*\[[^\]]+\]/m);
      const end = nextSec ? start + secMatch[0].length + nextSec.index : content.length;
      return { start, end };
    }
    // Root inline vars = { ... } BEFORE any [section] header
    const firstSec = content.match(/^[ \t]*\[[^\]]+\]/m);
    const rootEnd = firstSec ? firstSec.index : content.length;
    const inlineMatch = content.slice(0, rootEnd).match(/^[ \t]*vars[ \t]*=[ \t]*\{/m);
    if (inlineMatch) {
      const start = inlineMatch.index;
      const openBrace = content.indexOf('{', start);
      let depth = 1;
      let i = openBrace + 1;
      let quote = null;
      while (i < rootEnd && depth > 0) {
        const ch = content[i];
        if (quote) {
          if (quote === '"' && ch === '\\') { i += 2; continue; }
          if (ch === quote) quote = null;
        } else if (ch === '"' || ch === "'") {
          quote = ch;
        } else if (ch === '{') {
          depth++;
        } else if (ch === '}') {
          depth--;
        }
        i++;
      }
      return { start, end: i };
    }
    return { start: 0, end: rootEnd };
  }
  // JSON/JSONC: strip comments (preserving offsets) and find top-level (depth 1) "vars": { ... }
  const cleaned = stripJsComments(content);
  let depth = 0;
  let i = 0;
  while (i < cleaned.length) {
    const ch = cleaned[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const strStart = i;
      i++;
      while (i < cleaned.length) {
        if (cleaned[i] === '\\') { i += 2; continue; }
        if (cleaned[i] === quote) { i++; break; }
        i++;
      }
      if (depth === 1 && cleaned.slice(strStart + 1, i - 1) === 'vars') {
        let j = i;
        while (j < cleaned.length && /\s/.test(cleaned[j])) j++;
        if (cleaned[j] === ':') {
          j++;
          while (j < cleaned.length && /\s/.test(cleaned[j])) j++;
          if (cleaned[j] === '{') {
            const objStart = j;
            let objDepth = 1;
            let k = objStart + 1;
            let q = null;
            while (k < cleaned.length && objDepth > 0) {
              const c = cleaned[k];
              if (q) {
                if (c === '\\') { k += 2; continue; }
                if (c === q) q = null;
              } else if (c === '"' || c === "'") {
                q = c;
              } else if (c === '{') {
                objDepth++;
              } else if (c === '}') {
                objDepth--;
              }
              k++;
            }
            return { start: objStart, end: k };
          }
        }
      }
      continue;
    }
    if (ch === '{') depth++;
    else if (ch === '}') depth = Math.max(0, depth - 1);
    i++;
  }
  return { start: 0, end: content.length };
}

function collectJsonDirectKeyLines(cleaned, objStart, objEnd, offsets) {
  const keyLines = new Map();
  let depth = 0;
  let i = objStart;
  while (i < objEnd) {
    const ch = cleaned[i];
    if (ch === '"' || ch === "'") {
      const quote = ch;
      const strStart = i;
      i++;
      while (i < objEnd) {
        if (cleaned[i] === '\\') { i += 2; continue; }
        if (cleaned[i] === quote) { i++; break; }
        i++;
      }
      if (depth === 1) {
        let j = i;
        while (j < objEnd && /\s/.test(cleaned[j])) j++;
        if (cleaned[j] === ':') {
          const key = cleaned.slice(strStart + 1, i - 1);
          if (!keyLines.has(key)) {
            keyLines.set(key, offsetToLine(offsets, strStart));
          }
        }
      }
      continue;
    }
    if (ch === '{' || ch === '[') depth++;
    else if (ch === '}' || ch === ']') depth = Math.max(0, depth - 1);
    i++;
  }
  return keyLines;
}

function extractWrangler(relPath, content, fileSet) {
  let parsed;
  const isToml = relPath.endsWith('.toml');
  try {
    if (isToml) {
      parsed = toml.parse(content);
    } else {
      parsed = parseJsonc(content);
    }
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== 'object') return null;

  const offsets = computeLineOffsets(content);
  const dir = path.posix.dirname(relPath);
  const name = typeof parsed.name === 'string' ? parsed.name : path.posix.basename(dir === '.' ? 'worker' : dir);
  let mainFile = null;
  let mainLine = 1;
  if (typeof parsed.main === 'string') {
    const joined = dir === '.' ? parsed.main : path.posix.join(dir, parsed.main);
    mainFile = tryResolveCandidate(joined, fileSet) || path.posix.normalize(joined).replace(/^\.\//, '');
    if (isToml) {
      const firstSec = content.match(/^[ \t]*\[[^\]]+\]/m);
      const rootEnd = firstSec ? firstSec.index : content.length;
      mainLine = findKeyLineInRange(stripPyComments(content), 'main', 0, rootEnd);
    } else {
      const cleaned = stripJsComments(content);
      const rootObjStart = cleaned.indexOf('{');
      const rootKeyLines = rootObjStart === -1 ? new Map() : collectJsonDirectKeyLines(cleaned, rootObjStart, cleaned.length, offsets);
      mainLine = rootKeyLines.get('main') || 1;
    }
  }

  const crons = Array.isArray(parsed.triggers && parsed.triggers.crons)
    ? parsed.triggers.crons.filter(c => typeof c === 'string')
    : [];
  const routes = [];
  if (typeof parsed.route === 'string') routes.push(parsed.route);
  if (Array.isArray(parsed.routes)) {
    for (const r of parsed.routes) {
      if (typeof r === 'string') routes.push(r);
      else if (r && typeof r.pattern === 'string') routes.push(r.pattern);
    }
  }

  // Env var NAMES only - never read or store values!
  const envVars = [];
  if (parsed.vars && typeof parsed.vars === 'object') {
    const varsRange = findRootVarsRange(content, isToml);
    const jsonKeyLines = isToml
      ? null
      : collectJsonDirectKeyLines(stripJsComments(content), varsRange.start, varsRange.end, offsets);
    const tomlClean = isToml ? stripPyComments(content) : null;
    for (const key of Object.keys(parsed.vars)) {
      if (/^[A-Z_][A-Z0-9_]*$/.test(key)) {
        const line = isToml
          ? findKeyLineInRange(tomlClean, key, varsRange.start, varsRange.end)
          : (jsonKeyLines.get(key) || 1);
        envVars.push({ name: key, line });
      }
    }
  }

  return {
    name,
    configFile: relPath,
    mainFile,
    mainLine,
    routes,
    crons,
    envVars,
  };
}

module.exports = {
  TS_JS_EXTS,
  stripJsComments,
  stripPyComments,
  stripSqlComments,
  loadPathAliases,
  resolveTsJsImport,
  extractTsJs,
  extractPython,
  extractSql,
  extractWrangler,
  isTestFile,
};
