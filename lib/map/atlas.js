'use strict';

const path = require('node:path');
const { openRoot } = require('../vault/files');
const { policyAt } = require('../vault/review');
const { snapshot } = require('../vault/store');

function summarizeBody(body) {
  if (!body) return '';
  const lines = body.split('\n').map(l => l.trim()).filter(Boolean);
  const ruling = lines.find(l => /^Ruling:/i.test(l));
  const chosen = (ruling || lines[0] || '').replace(/[\r\n]+/g, ' ').trim();
  return chosen.length > 180 ? `${chosen.slice(0, 177)}...` : chosen;
}

/**
 * Load ONLY active, cryptographically/policy-verified reviewed decisions from
 * <vault>/atlas/decisions/ (and verified append-only successors in atlas/revisions/)
 * matching `projectSlug`.
 *
 * Reuses the vault's canonical openRoot + snapshot + verifyReview pipeline (read-only).
 * Never renders or returns raw sources/ records (sources/ is only inspected internally
 * by verifyReview when an Atlas decision references approval evidence).
 */
function loadActiveAtlasDecisions(vaultPath, projectSlug) {
  if (!vaultPath || !projectSlug) return [];
  const resolvedVault = path.resolve(vaultPath);
  const { root, meta, strictPerms } = openRoot(resolvedVault, false);
  const policy = policyAt(root, strictPerms);
  const snap = snapshot(root, ['atlas'], policy, true, meta.mode, strictPerms);

  const target = String(projectSlug).trim().toLowerCase();
  const decisions = [];

  for (const doc of snap.records.values()) {
    const m = doc.metadata;
    if (m.scope !== 'atlas') continue;
    if (m.kind !== 'decision') continue;
    if (m.status !== 'active') continue;
    if (m.authority !== 'reviewed') continue;

    const proj = typeof m.project === 'string' ? m.project.trim().toLowerCase() : '';
    if (proj !== target) continue;

    const body = Array.isArray(doc.lines) && typeof doc.bodyAt === 'number'
      ? doc.lines.slice(doc.bodyAt + 1, -1).join('\n')
      : String(doc.body || '');

    decisions.push({
      id: m.id,
      title: String(m.title || m.id).replace(/[\r\n]+/g, ' ').trim(),
      project: m.project,
      recordedAt: typeof m.recorded_at === 'string' ? m.recorded_at : null,
      eventAt: typeof m.event_at === 'string' ? m.event_at : null,
      summary: summarizeBody(body),
      file: doc.path,
    });
  }

  decisions.sort((a, b) => String(b.recordedAt || b.eventAt || '').localeCompare(String(a.recordedAt || a.eventAt || '')));
  return decisions;
}

module.exports = {
  loadActiveAtlasDecisions,
};
