'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');

const MAX_DECISION_BYTES = 512 * 1024;
const MAX_REVISION_HOPS = 64;
const IS_POSIX = process.platform !== 'win32';
const NO_FOLLOW = IS_POSIX && typeof fs.constants.O_NOFOLLOW === 'number' ? fs.constants.O_NOFOLLOW : 0;

function sha256Hex(text) {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

function parseScalar(raw) {
  const trimmed = raw.trim();
  if (!trimmed) return '';
  if ((trimmed.startsWith('"') && trimmed.endsWith('"')) ||
      (trimmed.startsWith('{') && trimmed.endsWith('}')) ||
      (trimmed.startsWith('[') && trimmed.endsWith(']'))) {
    try {
      return JSON.parse(trimmed);
    } catch {
      return trimmed.replace(/^"|"$/g, '');
    }
  }
  if (trimmed.startsWith("'") && trimmed.endsWith("'")) {
    return trimmed.slice(1, -1);
  }
  return trimmed;
}

function parseFrontmatterOnly(content) {
  const normalized = content.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) return null;
  const endIdx = normalized.indexOf('\n---\n', 4);
  if (endIdx === -1) return null;
  const header = normalized.slice(4, endIdx);
  const meta = Object.create(null);
  for (const line of header.split('\n')) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1);
    if (key) meta[key] = parseScalar(val);
  }
  return { meta, bodyOffset: endIdx + 5, normalized };
}

function parseDecisionFrontmatter(content) {
  const parsed = parseFrontmatterOnly(content);
  if (!parsed) return null;
  return {
    meta: parsed.meta,
    body: parsed.normalized.slice(parsed.bodyOffset).trim(),
  };
}

function summarizeBody(body) {
  if (!body) return '';
  const lines = body.split('\n').map(l => l.trim()).filter(Boolean);
  const ruling = lines.find(l => /^Ruling:/i.test(l));
  const chosen = (ruling || lines[0] || '').replace(/[\r\n]+/g, ' ').trim();
  return chosen.length > 180 ? `${chosen.slice(0, 177)}...` : chosen;
}

function assertConfinedDir(realVault, dirPath) {
  let lstat;
  try {
    lstat = fs.lstatSync(dirPath);
  } catch {
    return false;
  }
  if (!lstat.isDirectory() || lstat.isSymbolicLink()) return false;
  let realDir;
  try {
    realDir = fs.realpathSync(dirPath);
  } catch {
    return false;
  }
  return realDir === realVault || realDir.startsWith(realVault + path.sep);
}

function readConfinedMarkdown(realVault, filePath) {
  let lstat;
  try {
    lstat = fs.lstatSync(filePath);
  } catch {
    return null;
  }
  if (!lstat.isFile() || lstat.isSymbolicLink() || lstat.size > MAX_DECISION_BYTES) return null;
  let realFile;
  try {
    realFile = fs.realpathSync(filePath);
  } catch {
    return null;
  }
  if (!realFile.startsWith(realVault + path.sep)) return null;
  let fd;
  try {
    fd = fs.openSync(filePath, fs.constants.O_RDONLY | NO_FOLLOW);
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile() || fstat.size > MAX_DECISION_BYTES) return null;
    return fs.readFileSync(fd, 'utf8');
  } catch {
    return null;
  } finally {
    if (fd !== undefined) fs.closeSync(fd);
  }
}

function hasValidApproval(meta) {
  const approval = meta.approval;
  if (!approval || typeof approval !== 'object' || Array.isArray(approval)) return false;
  return (
    typeof approval.actor === 'string' && approval.actor.trim().length > 0 &&
    typeof approval.approved_at === 'string' && approval.approved_at.trim().length > 0 &&
    typeof approval.revision === 'string' && approval.revision.trim().length > 0
  );
}

function resolveLatestRevision(realVault, revisionsDir, recordId, baseContent, baseRelFile) {
  let currentContent = baseContent;
  let currentRelFile = baseRelFile;
  const recordRevDir = path.join(revisionsDir, recordId);
  if (!assertConfinedDir(realVault, recordRevDir)) {
    return { content: currentContent, relFile: currentRelFile };
  }

  const seen = new Set();
  for (let hop = 0; hop < MAX_REVISION_HOPS; hop++) {
    const version = sha256Hex(currentContent);
    if (seen.has(version)) break;
    seen.add(version);
    const nextFile = path.join(recordRevDir, `${version}.md`);
    const nextContent = readConfinedMarkdown(realVault, nextFile);
    if (nextContent === null) break;
    currentContent = nextContent;
    currentRelFile = `atlas/revisions/${recordId}/${version}.md`;
  }
  return { content: currentContent, relFile: currentRelFile };
}

/**
 * Load ONLY active, reviewed, approved decisions from <vault>/atlas/decisions/
 * (following append-only successors in <vault>/atlas/revisions/<id>/) matching `projectSlug`.
 * Never reads sources/ or any other vault directory.
 */
function loadActiveAtlasDecisions(vaultPath, projectSlug) {
  if (!vaultPath || !projectSlug) return [];
  const resolvedVault = path.resolve(vaultPath);
  let realVault;
  try {
    const vStat = fs.lstatSync(resolvedVault);
    if (!vStat.isDirectory() || vStat.isSymbolicLink()) return [];
    realVault = fs.realpathSync(resolvedVault);
  } catch {
    return [];
  }

  const atlasDir = path.join(resolvedVault, 'atlas');
  const decisionsDir = path.join(atlasDir, 'decisions');
  const revisionsDir = path.join(atlasDir, 'revisions');
  if (!assertConfinedDir(realVault, atlasDir) || !assertConfinedDir(realVault, decisionsDir)) {
    return [];
  }

  let entries;
  try {
    entries = fs.readdirSync(decisionsDir, { withFileTypes: true });
  } catch {
    return [];
  }

  const target = String(projectSlug).trim().toLowerCase();
  const decisions = [];

  for (const entry of entries) {
    if (!entry.isFile() || entry.isSymbolicLink()) continue;
    if (!entry.name.endsWith('.md')) continue;
    const abs = path.join(decisionsDir, entry.name);
    const baseContent = readConfinedMarkdown(realVault, abs);
    if (baseContent === null) continue;

    const baseParsed = parseFrontmatterOnly(baseContent);
    if (!baseParsed) continue;
    const recordId = typeof baseParsed.meta.id === 'string' && baseParsed.meta.id.trim()
      ? baseParsed.meta.id.trim()
      : entry.name.replace(/\.md$/, '');

    // Follow any append-only approved revisions in atlas/revisions/<id>/
    const latest = resolveLatestRevision(
      realVault,
      revisionsDir,
      recordId,
      baseContent,
      `atlas/decisions/${entry.name}`,
    );

    // Filter strictly on frontmatter BEFORE reading/summarizing body
    const parsed = latest.content === baseContent ? baseParsed : parseFrontmatterOnly(latest.content);
    if (!parsed) continue;
    const { meta } = parsed;

    if (String(meta.kind || '').toLowerCase() !== 'decision') continue;
    if (String(meta.status || '').toLowerCase() !== 'active') continue;
    if (String(meta.authority || '').toLowerCase() !== 'reviewed') continue;
    if (!hasValidApproval(meta)) continue;

    const proj = typeof meta.project === 'string' ? meta.project.trim().toLowerCase() : '';
    if (proj !== target) continue;

    const body = parsed.normalized.slice(parsed.bodyOffset).trim();
    decisions.push({
      id: typeof meta.id === 'string' ? meta.id : recordId,
      title: typeof meta.title === 'string' ? meta.title.replace(/[\r\n]+/g, ' ').trim() : recordId,
      project: meta.project,
      recordedAt: typeof meta.recorded_at === 'string' ? meta.recorded_at : null,
      eventAt: typeof meta.event_at === 'string' ? meta.event_at : null,
      summary: summarizeBody(body),
      file: latest.relFile,
    });
  }

  decisions.sort((a, b) => String(b.recordedAt || b.eventAt || '').localeCompare(String(a.recordedAt || a.eventAt || '')));
  return decisions;
}

module.exports = {
  parseDecisionFrontmatter,
  loadActiveAtlasDecisions,
};
