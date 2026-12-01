'use strict';

const path = require('node:path');
const { UnsafePathError, ownedRuntimeFile, readFile } = require('../vault/files');

const ROUNDS_BASELINE = '.00system/rounds-baseline.json';
const ROUNDS_REPORT = '.00system/rounds-report.json';
const MAX_REPORT_READ = 2 * 1024 * 1024;
const MAX_STORED_FINDINGS = 250;
const MAX_NOTICE_BYTES = 360;

const KNOWN_FINDING_KINDS = new Set([
  'layout_issue',
  'identity_missing',
  'identity_issue',
  'pin_drift',
  'permission_warning',
  'oversized_file',
  'baseline_corrupt',
  'deleted',
  'reviewed_drift',
  'quarantined',
  'crew_changed',
  'crew_added',
  'outside_edit',
  'untracked_file',
  'stale_backup',
  'guard_tripped',
  'guard_state_issue',
]);

const ISO_UTC_PARTS_RE = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,3}))?Z$/;
const SAFE_VAULT_REL_PATH_RE = /^(?:crew|atlas|sources|\.00system)\/[a-zA-Z0-9][a-zA-Z0-9._/-]{0,120}$/;

function sanitizeInline(value) {
  return String(value ?? '')
    .replace(/[\u0000-\u001f\u007f-\u009f\u2028\u2029\u202a-\u202e\u2066-\u2069]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function normalizeFindingKind(kind) {
  return typeof kind === 'string' && KNOWN_FINDING_KINDS.has(kind) ? kind : 'unknown_issue';
}

function normalizeCheckedAt(value) {
  if (typeof value !== 'string') return 'recent';
  const match = ISO_UTC_PARTS_RE.exec(value);
  if (!match) return 'recent';
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const ms = match[7] ? Number(match[7].padEnd(3, '0')) : 0;
  if (month < 1 || month > 12 || day < 1 || day > 31 || hour > 23 || minute > 59 || second > 59) {
    return 'recent';
  }
  const dt = new Date(Date.UTC(year, month - 1, day, hour, minute, second, ms));
  if (
    Number.isNaN(dt.getTime()) ||
    dt.getUTCFullYear() !== year ||
    dt.getUTCMonth() !== month - 1 ||
    dt.getUTCDate() !== day ||
    dt.getUTCHours() !== hour ||
    dt.getUTCMinutes() !== minute ||
    dt.getUTCSeconds() !== second
  ) {
    return 'recent';
  }
  return value;
}

function isSafeVaultRelativePath(value) {
  return typeof value === 'string' &&
    SAFE_VAULT_REL_PATH_RE.test(value) &&
    !value.includes('..') &&
    !value.includes('//');
}

function displayFindingPath(rawPath, kind, allowedScopes = null) {
  const safeKind = normalizeFindingKind(kind);
  const restrictedMode = Array.isArray(allowedScopes);
  if (safeKind === 'stale_backup') {
    return 'backup';
  }
  if (isSafeVaultRelativePath(rawPath)) {
    const scope = rawPath.split('/')[0];
    if (restrictedMode && (scope === 'atlas' || scope === 'sources') && !allowedScopes.includes(scope)) {
      return `${scope}/<restricted>`;
    }
    return rawPath;
  }
  if (typeof rawPath === 'string') {
    const first = rawPath.split('/')[0];
    if (first === 'atlas' || first === 'sources') {
      if (restrictedMode && !allowedScopes.includes(first)) return `${first}/<restricted>`;
      return `${first}/<unusual-path>`;
    }
    if (first === 'crew' || first === '.00system') {
      return `${first}/<unusual-path>`;
    }
  }
  return '<restricted>';
}

function truncateUtf8Bytes(text, maxBytes = MAX_NOTICE_BYTES) {
  if (Buffer.byteLength(text, 'utf8') <= maxBytes) return text;
  const suffix = '...';
  const suffixBytes = Buffer.byteLength(suffix, 'utf8');
  if (maxBytes <= suffixBytes) return suffix.slice(0, Math.max(0, maxBytes));
  const budget = maxBytes - suffixBytes;
  let out = '';
  let used = 0;
  for (const ch of text) {
    const bytes = Buffer.byteLength(ch, 'utf8');
    if (used + bytes > budget) break;
    out += ch;
    used += bytes;
  }
  return out + suffix;
}

function isValidFindingItem(item) {
  return Boolean(
    item &&
    typeof item === 'object' &&
    !Array.isArray(item) &&
    typeof item.kind === 'string' &&
    typeof item.path === 'string',
  );
}

function summarizeFindings(findings, totalCount = null, allowedScopes = null) {
  const list = Array.isArray(findings) ? findings.filter(isValidFindingItem) : [];
  const total = Number.isInteger(totalCount) && totalCount > list.length ? totalCount : list.length;
  if (!list.length) {
    return total > 0 ? `${total} ${total === 1 ? 'issue' : 'issues'}` : 'none';
  }
  const preview = list
    .slice(0, 3)
    .map(item => `${normalizeFindingKind(item.kind)}: ${displayFindingPath(item.path, item.kind, allowedScopes)}`)
    .join('; ');
  const shown = Math.min(list.length, 3);
  const extra = total > shown ? ` (+${total - shown} more)` : '';
  return `${preview}${extra}`;
}

function formatHousekeepingNotice(report, allowedScopes = null) {
  if (!report || typeof report !== 'object' || report.state !== 'drift' || !Array.isArray(report.findings)) {
    return null;
  }
  const validFindings = report.findings.filter(isValidFindingItem);
  if (validFindings.length !== report.findings.length) {
    return null;
  }
  const count = Number.isInteger(report.count) && report.count >= validFindings.length && report.count > 0
    ? report.count
    : validFindings.length;
  if (count <= 0) return null;
  const when = normalizeCheckedAt(report.checked_at);
  const noun = count === 1 ? 'item' : 'items';
  const detail = validFindings.length
    ? summarizeFindings(validFindings, count, allowedScopes ?? [])
    : `${count} ${noun}`;
  const prefix = `Zero left a note from ${when} rounds: ${count} ${noun} (`;
  const suffix = '). Open Zero in a clean window to resolve.';
  const detailBudget = MAX_NOTICE_BYTES - Buffer.byteLength(prefix, 'utf8') - Buffer.byteLength(suffix, 'utf8');
  if (detailBudget >= 8) {
    return `${prefix}${truncateUtf8Bytes(detail, detailBudget)}${suffix}`;
  }
  return truncateUtf8Bytes(`Zero left a note from ${when} rounds: ${count} ${noun}. Open Zero in a clean window to resolve.`, MAX_NOTICE_BYTES);
}

function readRoundsReport(root, strictPerms = false) {
  const stat = ownedRuntimeFile(root, ROUNDS_REPORT, strictPerms);
  if (!stat) return null;
  const reportPath = path.join(root, ROUNDS_REPORT);
  try {
    const parsed = JSON.parse(readFile(reportPath, MAX_REPORT_READ, strictPerms));
    if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed) || parsed.schema !== 1) return null;
    if (!Array.isArray(parsed.findings) || !parsed.findings.every(isValidFindingItem)) return null;
    return parsed;
  } catch (error) {
    if (error instanceof UnsafePathError) throw error;
    return null;
  }
}

function readHousekeepingNotice(root, strictPerms = false, allowedScopes = null) {
  const report = readRoundsReport(root, strictPerms);
  return formatHousekeepingNotice(report, allowedScopes);
}

module.exports = {
  ROUNDS_BASELINE,
  ROUNDS_REPORT,
  MAX_REPORT_READ,
  MAX_STORED_FINDINGS,
  MAX_NOTICE_BYTES,
  KNOWN_FINDING_KINDS,
  sanitizeInline,
  normalizeFindingKind,
  normalizeCheckedAt,
  truncateUtf8Bytes,
  isValidFindingItem,
  summarizeFindings,
  formatHousekeepingNotice,
  readRoundsReport,
  readHousekeepingNotice,
};
