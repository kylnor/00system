'use strict';

const fs = require('node:fs');
const path = require('node:path');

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

function parseDecisionFrontmatter(content) {
  const normalized = content.replace(/\r\n/g, '\n');
  if (!normalized.startsWith('---\n')) return null;
  const endIdx = normalized.indexOf('\n---\n', 4);
  if (endIdx === -1) return null;
  const header = normalized.slice(4, endIdx);
  const body = normalized.slice(endIdx + 5).trim();
  const meta = Object.create(null);
  for (const line of header.split('\n')) {
    const colon = line.indexOf(':');
    if (colon <= 0) continue;
    const key = line.slice(0, colon).trim();
    const val = line.slice(colon + 1);
    if (key) meta[key] = parseScalar(val);
  }
  return { meta, body };
}

function summarizeBody(body) {
  if (!body) return '';
  const lines = body.split('\n').map(l => l.trim()).filter(Boolean);
  const ruling = lines.find(l => /^Ruling:/i.test(l));
  const chosen = ruling || lines[0] || '';
  return chosen.length > 180 ? `${chosen.slice(0, 177)}...` : chosen;
}

/**
 * Load ONLY active, reviewed decisions from <vault>/atlas/decisions/ matching `projectSlug`.
 * Never reads sources/ or any other vault directory.
 */
function loadActiveAtlasDecisions(vaultPath, projectSlug) {
  if (!vaultPath || !projectSlug) return [];
  const decisionsDir = path.join(path.resolve(vaultPath), 'atlas', 'decisions');
  let entries;
  try {
    const dirStat = fs.lstatSync(decisionsDir);
    if (!dirStat.isDirectory() || dirStat.isSymbolicLink()) return [];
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
    let content;
    try {
      const stat = fs.lstatSync(abs);
      if (!stat.isFile() || stat.isSymbolicLink() || stat.size > 512 * 1024) continue;
      content = fs.readFileSync(abs, 'utf8');
    } catch {
      continue;
    }

    const parsed = parseDecisionFrontmatter(content);
    if (!parsed) continue;
    const { meta, body } = parsed;
    if (String(meta.status || '').toLowerCase() !== 'active') continue;
    if (String(meta.authority || '').toLowerCase() !== 'reviewed') continue;

    const proj = typeof meta.project === 'string' ? meta.project.trim().toLowerCase() : '';
    if (proj !== target) continue;

    decisions.push({
      id: typeof meta.id === 'string' ? meta.id : entry.name.replace(/\.md$/, ''),
      title: typeof meta.title === 'string' ? meta.title : entry.name.replace(/\.md$/, ''),
      project: meta.project,
      recordedAt: typeof meta.recorded_at === 'string' ? meta.recorded_at : null,
      eventAt: typeof meta.event_at === 'string' ? meta.event_at : null,
      summary: summarizeBody(body),
      file: `atlas/decisions/${entry.name}`,
    });
  }

  decisions.sort((a, b) => String(b.recordedAt || b.eventAt || '').localeCompare(String(a.recordedAt || a.eventAt || '')));
  return decisions;
}

module.exports = {
  parseDecisionFrontmatter,
  loadActiveAtlasDecisions,
};
